//! Append-only audit ledger backed by a JSON-L file with POSIX file locking.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

use crate::{
    hex_lower, validate_canonical_payload, validate_identifiers, AuditEvent, AuditLedgerReader,
    AuditLedgerWriter, AuditVerifier, ChainVerificationReport, LedgerError, SigningKey,
    VerificationPolicy, GENESIS_PREV_HASH, HASH_VERSION, MAX_PAYLOAD_BYTES,
};

/// POSIX NAME_MAX: maximum length in bytes of a single directory entry component.
const MAX_NAME_BYTES: usize = 255;

/// Every record a writer emits starts with these bytes (fixed key order, `sequence` first).
const RECORD_START: &[u8] = b"{\"sequence\":";

/// Bounded retry budget for `(dev, ino)` path-swap re-verification after acquiring `LOCK_EX`.
const REOPEN_ATTEMPTS: usize = 16;

/// True when `fragment` is a plausible prefix of a record that was truncated mid-write.
/// Foreign files (which do not begin with `{"sequence":`) return false so recovery never
/// truncates or copies arbitrary non-ledger data.
fn is_torn_record(fragment: &[u8]) -> bool {
    fragment.starts_with(RECORD_START) || RECORD_START.starts_with(fragment)
}

/// `bytes` without the padding every reader drops from both ends of a line
/// ([`crate::RECORD_PADDING`]: space, tab, CR, LF).
fn trim_padding(bytes: &[u8]) -> &[u8] {
    let padding = |b: &u8| matches!(*b, b' ' | b'\t' | b'\r' | b'\n');
    let start = bytes
        .iter()
        .position(|b| !padding(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !padding(b))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// Parse one stored line. Bytes that are not UTF-8 are a malformed record like any other line
/// that does not parse, so a verifier reports them at their position instead of failing to read.
fn parse_record_bytes(line: &[u8]) -> Result<AuditEvent, LedgerError> {
    let text = std::str::from_utf8(line).map_err(|e| {
        LedgerError::InvalidInput(format!("malformed JSON: record is not valid UTF-8: {e}"))
    })?;
    AuditEvent::from_json_line(text)
}

/// The records of a JSON Lines ledger, framed the way every reader of this crate and of the
/// Python package frames them: a record ends at LF and nowhere else; spaces, tabs and CRs at
/// both ends of a line are dropped; a line that is empty afterwards is skipped. Every other
/// line is yielded with its 1-based line number and the result of parsing it. `Err` items are
/// read failures; nothing follows one.
pub struct RecordLines<R> {
    reader: R,
    line_no: usize,
    buf: Vec<u8>,
    done: bool,
}

impl<R: BufRead> RecordLines<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line_no: 0,
            buf: Vec::new(),
            done: false,
        }
    }
}

impl<R: BufRead> Iterator for RecordLines<R> {
    type Item = std::io::Result<(usize, Result<AuditEvent, LedgerError>)>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            self.buf.clear();
            match self.reader.read_until(b'\n', &mut self.buf) {
                Ok(0) => self.done = true,
                Ok(_) => {
                    self.line_no += 1;
                    let line = trim_padding(&self.buf);
                    if !line.is_empty() {
                        return Some(Ok((self.line_no, parse_record_bytes(line))));
                    }
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        None
    }
}

/// Flush the directory at `dir` so that an entry just created in it survives a crash.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)?
        .sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "directory fsync is unsupported on this platform",
    ))
}

/// Normalize `dir` to an absolute path lexically (without following symlinks) so parent walks
/// reach the filesystem root even when the caller supplied a relative ledger path.
#[cfg(unix)]
fn lexical_abs_dir(dir: &Path) -> PathBuf {
    use std::path::Component;
    let joined = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(dir),
            Err(_) => dir.to_path_buf(),
        }
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

/// Flush `directory` and every enclosing directory on the same filesystem so the file's entry
/// and any ancestor directories created earlier survive a crash even if a previous create was
/// interrupted before flushing its directory chain.
///
/// Stops at a mount boundary, the filesystem root, or an ancestor that cannot be opened; if a
/// directory IS opened and `fsync` fails, that error is propagated.
#[cfg(unix)]
fn fsync_naming_chain(directory: &Path) -> std::io::Result<()> {
    let mut child = lexical_abs_dir(directory);
    let Ok(start_meta) = std::fs::metadata(&child) else {
        return Ok(());
    };
    let device = start_meta.dev();

    loop {
        let dir_file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&child)
        {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };
        dir_file.sync_all()?;

        let Some(parent) = child.parent() else {
            return Ok(());
        };
        if parent == child || parent.as_os_str().is_empty() {
            return Ok(());
        }
        match std::fs::metadata(parent) {
            Ok(meta) if meta.dev() == device => {}
            _ => return Ok(()),
        }
        child = parent.to_path_buf();
    }
}

#[cfg(not(unix))]
fn fsync_naming_chain(_directory: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "directory fsync is unsupported on this platform",
    ))
}

/// Create missing directories for `directory` with mode `0o700` on Unix and flush each parent.
#[cfg(unix)]
fn make_directories(directory: &Path) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut probe = directory;
    while !probe.is_dir() {
        missing.push(probe.to_path_buf());
        match probe.parent() {
            Some(up) if !up.as_os_str().is_empty() && up != probe => probe = up,
            _ => break,
        }
    }
    missing.reverse();
    for dir in &missing {
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
            Err(e) => return Err(e),
        }
        sync_dir(parent_dir(dir))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_directories(_directory: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "durable directory creation is unsupported on this platform",
    ))
}

/// Clear `O_NONBLOCK` on an open file descriptor after verifying it is a regular file.
#[cfg(unix)]
fn clear_nonblock(file: &File) -> std::io::Result<()> {
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK != 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Enforce owner-only (`0600`) permissions on an open file descriptor via `fchmod`.
#[cfg(unix)]
fn restrict_fd_to_owner(file: &File) -> std::io::Result<()> {
    let meta = file.metadata()?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Build the torn-tail sidecar path for `ledger_path`, clamped to `MAX_NAME_BYTES` (255 bytes).
fn sidecar_path(ledger_path: &Path, offset: u64, stamp: &str) -> PathBuf {
    let directory = parent_dir(ledger_path);
    let suffix = format!(".torn-{offset}-{stamp}");
    let raw_name = ledger_path
        .file_name()
        .map(|n| n.as_encoded_bytes())
        .unwrap_or(b"ledger");
    if raw_name.len() + suffix.len() <= MAX_NAME_BYTES {
        let mut out = ledger_path.as_os_str().to_os_string();
        out.push(&suffix);
        return PathBuf::from(out);
    }
    let digest = format!("~{}", &crate::sha256_hex(raw_name)[..16]);
    let budget = MAX_NAME_BYTES.saturating_sub(digest.len() + suffix.len());
    let name_str = ledger_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("ledger"));
    let mut end = budget.min(name_str.len());
    while end > 0 && !name_str.is_char_boundary(end) {
        end -= 1;
    }
    directory.join(format!("{}{}{}", &name_str[..end], digest, suffix))
}

/// The directory holding `path`; `.` for a bare file name.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Extract the `(dev, ino)` file identity on Unix for rotation/recreation detection.
#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_identity(_meta: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

/// In-memory sparse offset index for `get_event`, invalidated whenever the underlying file's
/// `(dev, ino)` changes or its length shrinks (rotation, recreation, or truncation).
#[derive(Default)]
struct SparseIndex {
    file_id: Option<(u64, u64)>,
    last_len: u64,
    entries: Vec<(u64, u64)>,
}

impl SparseIndex {
    fn sync_file(&mut self, file_id: (u64, u64), current_len: u64) {
        if self.file_id != Some(file_id) || current_len < self.last_len {
            self.entries.clear();
            self.file_id = Some(file_id);
        }
        self.last_len = current_len;
    }

    fn record_appends(
        &mut self,
        file_id: (u64, u64),
        pre_append_end: u64,
        new_len: u64,
        new_entries: &[(u64, u64)],
    ) {
        if self.file_id != Some(file_id) || pre_append_end < self.last_len {
            self.entries.clear();
            self.file_id = Some(file_id);
        }
        if let Some(&(first_seq, _)) = new_entries.first() {
            if self.entries.last().is_some_and(|&(s, _)| s >= first_seq) {
                self.entries.clear();
            }
        }
        self.entries.extend_from_slice(new_entries);
        self.last_len = new_len;
    }

    fn seek_offset(&self, sequence: u64, file_len: u64) -> u64 {
        let offset = match self.entries.binary_search_by_key(&sequence, |&(s, _)| s) {
            Ok(pos) => self.entries[pos].1,
            Err(pos) if pos > 0 => self.entries[pos - 1].1,
            _ => 0,
        };
        if offset <= file_len {
            offset
        } else {
            0
        }
    }
}

/// `YYYYMMDDTHHMMSSffffffZ` for a time given as microseconds since the Unix epoch.
fn utc_stamp(micros: u128) -> String {
    let secs = (micros / 1_000_000) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Day number to civil date in the proleptic Gregorian calendar (Hinnant, `civil_from_days`).
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}{:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        micros % 1_000_000
    )
}

/// End of the file as an append finds it under the exclusive lock.
struct Tail {
    /// The last record, or `None` for an empty ledger.
    last: Option<AuditEvent>,
    /// Length of the file; the append writes from here and a failed one cuts back to here.
    end_pos: u64,
    /// The last record lost its newline, so one is written before the next record.
    needs_newline: bool,
}

const TAIL_BLOCK_SIZE: u64 = 65536;

/// Append-only audit ledger backed by a JSON-L file on disk with POSIX permissions and sync_data durability.
#[derive(Clone)]
pub struct FileLedger {
    path: PathBuf,
    signing_key: Option<Arc<SigningKey>>,
    ledger_id: Arc<str>,
    lock: Arc<Mutex<()>>,
    index: Arc<Mutex<SparseIndex>>,
}

impl FileLedger {
    /// Open the audit ledger at `path`. Nothing is created here: the first append creates the
    /// file, with owner-only (0600) permissions on Unix systems, and its missing directories.
    /// Reading or verifying a path that does not exist therefore leaves it that way.
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, LedgerError> {
        Self::open(path, None)
    }

    /// Open the audit ledger at `path`, signing every appended event with a signing key: an
    /// `ed25519_dalek::SigningKey`, an [`crate::EcdsaP384SigningKey`] or a [`SigningKey`].
    /// Like [`FileLedger::new`], this creates nothing until the first append.
    pub fn with_signing_key<P: AsRef<Path>>(
        path: P,
        signing_key: impl Into<SigningKey>,
    ) -> Result<Self, LedgerError> {
        Self::open(path, Some(signing_key.into()))
    }

    fn open<P: AsRef<Path>>(path: P, signing_key: Option<SigningKey>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();

        // An existing regular file is kept owner-only via fd-based fchmod (best effort; a
        // verifier may not own it, and symlinks/FIFOs are never followed or modified).
        #[cfg(unix)]
        {
            if let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&path)
            {
                if let Ok(meta) = file.metadata() {
                    if meta.file_type().is_file() {
                        let _ = restrict_fd_to_owner(&file);
                    }
                }
            }
        }

        let mut id = [0u8; 16];
        crate::backend::fill_random(&mut id)
            .expect("RNG unavailable; cannot derive ledger identity");
        let ledger_id = hex_lower(&id);

        Ok(Self {
            path,
            signing_key: signing_key.map(Arc::new),
            ledger_id: ledger_id.into(),
            lock: Arc::new(Mutex::new(())),
            index: Arc::new(Mutex::new(SparseIndex::default())),
        })
    }

    /// Path to the underlying ledger file on disk.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Random 128-bit identity bound into event IDs for this ledger instance.
    pub fn ledger_id(&self) -> &str {
        &self.ledger_id
    }

    /// Read the last non-blank line of the first `len` bytes of the file backwards: O(record),
    /// not O(file).
    fn tail_record(file: &mut File, len: u64) -> Result<Option<String>, LedgerError> {
        if len == 0 {
            return Ok(None);
        }

        let mut pos = len;
        let mut tail_buf = Vec::new();

        while pos > 0 {
            let chunk_size = pos.min(TAIL_BLOCK_SIZE);
            pos -= chunk_size;
            file.seek(SeekFrom::Start(pos))
                .map_err(|e| LedgerError::LockError(format!("seek chunk failed: {e}")))?;

            let mut chunk = vec![0u8; chunk_size as usize];
            file.read_exact(&mut chunk)
                .map_err(|e| LedgerError::LockError(format!("read chunk failed: {e}")))?;

            chunk.extend_from_slice(&tail_buf);
            tail_buf = chunk;

            // Search backwards for a newline. Only line padding is skipped: any other byte,
            // such as 0x0C or 0x1C, is record content for every reader.
            let end = tail_buf
                .iter()
                .rposition(|b| !matches!(*b, b' ' | b'\t' | b'\r' | b'\n'))
                .map_or(0, |idx| idx + 1);
            let trimmed = &tail_buf[..end];
            if trimmed.is_empty() {
                continue;
            }

            let line_start = match trimmed.iter().rposition(|&b| b == b'\n') {
                Some(idx) => idx + 1,
                None if pos == 0 => 0,
                None => continue,
            };

            let line_bytes = trim_padding(&trimmed[line_start..]);
            let s = std::str::from_utf8(line_bytes).map_err(|e| {
                LedgerError::HashMismatch(format!("tail record is not valid UTF-8: {e}"))
            })?;
            return Ok(Some(s.to_string()));
        }

        Ok(None)
    }

    /// The bytes after the last newline of the first `len` bytes of the file, and the offset
    /// at which they start. Empty when the file ends with a newline.
    fn unterminated_tail(file: &mut File, len: u64) -> Result<(u64, Vec<u8>), LedgerError> {
        let mut pos = len;
        let mut tail = Vec::new();
        while pos > 0 {
            let chunk_size = pos.min(TAIL_BLOCK_SIZE);
            pos -= chunk_size;
            file.seek(SeekFrom::Start(pos))
                .map_err(|e| LedgerError::LockError(format!("seek chunk failed: {e}")))?;
            let mut chunk = vec![0u8; chunk_size as usize];
            file.read_exact(&mut chunk)
                .map_err(|e| LedgerError::LockError(format!("read chunk failed: {e}")))?;
            if let Some(idx) = chunk.iter().rposition(|&b| b == b'\n') {
                let mut fragment = chunk.split_off(idx + 1);
                fragment.extend_from_slice(&tail);
                return Ok((pos + idx as u64 + 1, fragment));
            }
            chunk.extend_from_slice(&tail);
            tail = chunk;
        }
        Ok((0, tail))
    }

    /// Open an existing ledger file read-only without following symlinks or blocking on FIFOs.
    /// Returns `Ok(None)` when the path does not exist and `allow_missing` is true.
    #[cfg(unix)]
    fn open_regular_readonly(
        &self,
        context: &str,
        allow_missing: bool,
    ) -> Result<Option<(File, std::fs::Metadata)>, LedgerError> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&self.path)
        {
            Ok(f) => f,
            Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(LedgerError::InvalidInput(format!(
                    "ledger path {} is a symbolic link",
                    self.path.display()
                )));
            }
            Err(e) => {
                return Err(LedgerError::LockError(format!(
                    "cannot open ledger for {context}: {e}"
                )));
            }
        };
        let meta = file.metadata().map_err(|e| {
            LedgerError::LockError(format!("cannot stat ledger for {context}: {e}"))
        })?;
        if !meta.file_type().is_file() {
            return Err(LedgerError::InvalidInput(format!(
                "ledger path {} is not a regular file",
                self.path.display()
            )));
        }
        clear_nonblock(&file).map_err(|e| {
            LedgerError::LockError(format!("cannot clear O_NONBLOCK for {context}: {e}"))
        })?;
        Ok(Some((file, meta)))
    }

    #[cfg(not(unix))]
    fn open_regular_readonly(
        &self,
        context: &str,
        allow_missing: bool,
    ) -> Result<Option<(File, std::fs::Metadata)>, LedgerError> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(LedgerError::LockError(format!(
                    "cannot open ledger for {context}: {e}"
                )));
            }
        };
        let meta = file.metadata().map_err(|e| {
            LedgerError::LockError(format!("cannot stat ledger for {context}: {e}"))
        })?;
        if !meta.file_type().is_file() {
            return Err(LedgerError::InvalidInput(format!(
                "ledger path {} is not a regular file",
                self.path.display()
            )));
        }
        Ok(Some((file, meta)))
    }

    /// Open and exclusively lock the ledger file for an append.
    ///
    /// On Unix: opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies `fstat` `S_ISREG`,
    /// creates missing directories (`0700`) and missing file (`0600`, `O_CREAT | O_EXCL`),
    /// acquires `flock(LOCK_EX)`, re-verifies that `lstat(path)` still matches `(st_dev, st_ino)`,
    /// enforces `0600` via `fchmod(fd)`, and flushes the full naming directory chain so even a
    /// previously interrupted create is durable on disk.
    #[cfg(unix)]
    fn open_locked_for_append(&self) -> Result<(File, (u64, u64)), LedgerError> {
        let open_err = |e: std::io::Error| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                LedgerError::InvalidInput(format!(
                    "ledger path {} is a symbolic link",
                    self.path.display()
                ))
            } else {
                LedgerError::LockError(format!("cannot open ledger file for writing: {e}"))
            }
        };
        let parent = parent_dir(&self.path);

        for _ in 0..REOPEN_ATTEMPTS {
            let file = match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&self.path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    make_directories(parent).map_err(|dir_err| {
                        LedgerError::InvalidInput(format!(
                            "cannot create parent directory: {dir_err}"
                        ))
                    })?;
                    match OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                        .open(&self.path)
                    {
                        Ok(f) => f,
                        Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => continue,
                        Err(ce) => return Err(open_err(ce)),
                    }
                }
                Err(e) => return Err(open_err(e)),
            };

            let held = file.metadata().map_err(|e| {
                LedgerError::LockError(format!("cannot stat ledger file for writing: {e}"))
            })?;
            if !held.file_type().is_file() {
                return Err(LedgerError::InvalidInput(format!(
                    "ledger path {} is not a regular file",
                    self.path.display()
                )));
            }
            clear_nonblock(&file).map_err(|e| {
                LedgerError::LockError(format!("cannot clear O_NONBLOCK on ledger file: {e}"))
            })?;

            Self::flock_ex(&file)?;

            let current = std::fs::symlink_metadata(&self.path).ok();
            let same_file = current.is_some_and(|cur| {
                cur.file_type().is_file() && cur.dev() == held.dev() && cur.ino() == held.ino()
            });
            if !same_file {
                Self::flock_un(&file);
                continue;
            }

            if let Err(e) = restrict_fd_to_owner(&file) {
                Self::flock_un(&file);
                return Err(LedgerError::LockError(format!(
                    "cannot enforce owner-only permissions on ledger file: {e}"
                )));
            }
            if let Err(e) = fsync_naming_chain(parent) {
                Self::flock_un(&file);
                return Err(LedgerError::LockError(format!(
                    "cannot sync ledger directory chain: {e}"
                )));
            }
            return Ok((file, file_identity(&held)));
        }

        Err(LedgerError::LockError(format!(
            "ledger path {} kept changing while acquiring lock",
            self.path.display()
        )))
    }

    #[cfg(not(unix))]
    fn open_locked_for_append(&self) -> Result<(File, (u64, u64)), LedgerError> {
        let err = std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "FileLedger requires Unix advisory locking and directory fsync",
        );
        Err(LedgerError::LockError(err.to_string()))
    }

    /// Read the end of the file for an append; the caller holds the exclusive lock.
    ///
    /// Bytes after the last newline that are not a record are what a writer killed in the
    /// middle of an append leaves behind. Only a plausible truncated record prefix
    /// (`{"sequence":...`) after a valid ledger record (or at byte 0) is set aside (see
    /// [`FileLedger::set_aside_torn_tail`]); foreign files are refused untouched. A complete
    /// record that lost only its newline is kept. Readers and verifiers never do this; they
    /// keep reporting the fragment as a malformed record until a writer runs.
    fn prepare_tail(&self, file: &mut File) -> Result<Tail, LedgerError> {
        let len = file
            .seek(SeekFrom::End(0))
            .map_err(|e| LedgerError::LockError(format!("seek end failed: {e}")))?;
        let (torn_at, fragment) = Self::unterminated_tail(file, len)?;
        let unterminated = trim_padding(&fragment);
        let torn = !unterminated.is_empty() && parse_record_bytes(unterminated).is_err();
        if torn && !is_torn_record(&fragment) {
            return Err(LedgerError::InvalidInput(format!(
                "refusing to truncate non-ledger tail at byte {torn_at}: bytes do not begin a ledger record"
            )));
        }
        let end_pos = if torn { torn_at } else { len };

        let last = match Self::tail_record(file, end_pos)? {
            None => None,
            Some(line) => Some(AuditEvent::from_json_line(&line)?),
        };
        if torn {
            self.set_aside_torn_tail(file, torn_at, &fragment)?;
        }
        Ok(Tail {
            last,
            end_pos,
            needs_newline: !torn && !fragment.is_empty(),
        })
    }

    /// Remove an incomplete record from the end of the file. `fragment` is everything after
    /// the last newline, starting at `offset`. It is first copied to
    /// `<ledger>.torn-<offset>-<UTC time>` (clamped to 255 bytes, 0600, synced) in the ledger's
    /// directory; if that copy cannot be written nothing is removed.
    fn set_aside_torn_tail(
        &self,
        file: &mut File,
        offset: u64,
        fragment: &[u8],
    ) -> Result<(), LedgerError> {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_micros());
        let sidecar = sidecar_path(&self.path, offset, &utc_stamp(micros));

        let save = || -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let mut copy = opts.open(&sidecar)?;
            copy.write_all(fragment)?;
            copy.sync_all()?;
            sync_dir(parent_dir(&sidecar))
        };
        save().map_err(|e| {
            LedgerError::LockError(format!(
                "cannot append to ledger with an incomplete record at byte {offset}: saving it \
                 to {sidecar:?} failed ({e}); nothing was removed"
            ))
        })?;
        file.set_len(offset)
            .and_then(|()| file.sync_data())
            .map_err(|e| {
                LedgerError::LockError(format!(
                    "cannot append to ledger with an incomplete record at byte {offset}: it was \
                     saved to {sidecar:?} but could not be removed ({e}); the tail needs recovery"
                ))
            })
    }

    /// Write `bytes` at `end_pos`, the end of the file, and flush them. If either step fails
    /// the file is cut back to `end_pos` before the error is returned: the caller is told the
    /// append failed, so no part of it may stay. If the cut fails too, the error says that the
    /// tail needs recovery.
    fn commit(file: &mut File, end_pos: u64, bytes: &[u8]) -> Result<(), LedgerError> {
        let written = file
            .seek(SeekFrom::Start(end_pos))
            .map_err(|e| format!("seek end failed: {e}"))
            .and_then(|_| {
                file.write_all(bytes)
                    .map_err(|e| format!("write_all failed: {e}"))
            })
            .and_then(|()| {
                file.sync_data()
                    .map_err(|e| format!("sync_data failed: {e}"))
            });
        let Err(cause) = written else {
            return Ok(());
        };
        if let Err(e) = file.set_len(end_pos) {
            return Err(LedgerError::LockError(format!(
                "{cause}, and what the append wrote could not be removed ({e}): the ledger tail \
                 needs recovery; bytes from offset {end_pos} on are not an acknowledged record"
            )));
        }
        // Best effort: the append has already failed and is reported as such.
        let _ = file.sync_data();
        Err(LedgerError::LockError(cause))
    }

    #[cfg(unix)]
    fn flock_op(file: &File, op: libc::c_int, label: &str) -> Result<(), LedgerError> {
        loop {
            let ret = unsafe { libc::flock(file.as_raw_fd(), op) };
            if ret == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(LedgerError::LockError(format!(
                "flock {label} failed: {err}"
            )));
        }
    }

    #[cfg(unix)]
    fn flock_ex(file: &File) -> Result<(), LedgerError> {
        Self::flock_op(file, libc::LOCK_EX, "LOCK_EX")
    }

    #[cfg(unix)]
    fn flock_sh(file: &File) -> Result<(), LedgerError> {
        Self::flock_op(file, libc::LOCK_SH, "LOCK_SH")
    }

    #[cfg(unix)]
    fn flock_un(file: &File) {
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
    }

    #[cfg(not(unix))]
    fn flock_ex(_file: &File) -> Result<(), LedgerError> {
        Err(LedgerError::LockError(
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "flock LOCK_EX is unsupported on this platform",
            )
            .to_string(),
        ))
    }

    #[cfg(not(unix))]
    fn flock_sh(_file: &File) -> Result<(), LedgerError> {
        Err(LedgerError::LockError(
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "flock LOCK_SH is unsupported on this platform",
            )
            .to_string(),
        ))
    }

    #[cfg(not(unix))]
    fn flock_un(_file: &File) {}

    fn current_time_nanos() -> Result<u64, LedgerError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok())
            .ok_or_else(|| LedgerError::InvalidTimestamp("clock outside 1970-2554".into()))
    }

    /// Append multiple events in a single group commit: O(payloads) digests computed outside lock,
    /// single fsync/sync_data call for the entire batch.
    pub fn append_batch(
        &self,
        events: &[(&str, &str, &str)],
    ) -> Result<Vec<AuditEvent>, LedgerError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        for &(event_type, actor, payload) in events {
            if payload.len() > MAX_PAYLOAD_BYTES {
                let detail = format!("payload exceeds {MAX_PAYLOAD_BYTES} bytes");
                return Err(LedgerError::InvalidInput(detail));
            }
            validate_identifiers(event_type, actor)?;
            validate_canonical_payload(payload)?;
        }

        // Precompute all payload digests outside lock: O(payload) work before locking
        let digests: Vec<String> = events
            .iter()
            .map(|&(_, _, payload)| crate::compute_payload_digest(payload))
            .collect();

        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());

        let (mut file, file_id) = self.open_locked_for_append()?;

        let append_res = (|| -> Result<Vec<AuditEvent>, LedgerError> {
            let now_ns = Self::current_time_nanos()?;
            let tail = self.prepare_tail(&mut file)?;
            let (first_seq, mut cur_prev_hash, mut last_ts) = match tail.last {
                None => (1u64, GENESIS_PREV_HASH.to_string(), None),
                Some(last_ev) => {
                    let next_seq = last_ev.sequence.checked_add(1).ok_or_else(|| {
                        LedgerError::SequenceDiscontinuity(
                            "sequence number overflow at u64::MAX".into(),
                        )
                    })?;
                    let parsed_ts =
                        crate::parse_timestamp_nanos(&last_ev.timestamp).ok_or_else(|| {
                            LedgerError::InvalidTimestamp(format!(
                                "cannot append after malformed tail timestamp: {:?}",
                                last_ev.timestamp
                            ))
                        })?;
                    (next_seq, last_ev.event_hash, Some(parsed_ts))
                }
            };

            let mut bytes_to_write = Vec::new();
            if tail.needs_newline {
                bytes_to_write.push(b'\n');
            }

            let mut committed = Vec::with_capacity(events.len());
            let mut index_entries = Vec::with_capacity(events.len());
            let mut running_offset = tail.end_pos + u64::from(tail.needs_newline);
            let mut cur_seq = first_seq;

            for (i, &(event_type, actor, payload)) in events.iter().enumerate() {
                let sequence = if i == 0 {
                    first_seq
                } else {
                    cur_seq = cur_seq.checked_add(1).ok_or_else(|| {
                        LedgerError::SequenceDiscontinuity(
                            "sequence number overflow at u64::MAX".into(),
                        )
                    })?;
                    cur_seq
                };
                let ts_ns = match last_ts {
                    None => now_ns,
                    Some(lts) => {
                        let min_ns = lts.checked_add(1).ok_or_else(|| {
                            LedgerError::InvalidTimestamp(
                                "timestamp overflow at u64::MAX nanoseconds".into(),
                            )
                        })?;
                        now_ns.max(min_ns)
                    }
                };
                last_ts = Some(ts_ns);
                let timestamp = ts_ns.to_string();

                let event_id = format!("ev_{}_{}", self.ledger_id, sequence);
                let event_hash = crate::compute_event_hash_from_digest(
                    sequence,
                    &event_id,
                    &timestamp,
                    event_type,
                    actor,
                    &cur_prev_hash,
                    &digests[i],
                );

                let signature = self
                    .signing_key
                    .as_deref()
                    .map(|key| key.try_sign_event_hash(&event_hash))
                    .transpose()?;

                let event = AuditEvent {
                    sequence,
                    event_id,
                    timestamp,
                    event_type: event_type.to_string(),
                    actor: actor.to_string(),
                    payload: payload.to_string(),
                    prev_hash: cur_prev_hash.clone(),
                    event_hash: event_hash.clone(),
                    signature,
                    hash_version: HASH_VERSION,
                };

                let line = event.to_json_line();
                index_entries.push((sequence, running_offset));
                running_offset += line.len() as u64 + 1; // +1 for newline

                bytes_to_write.extend_from_slice(line.as_bytes());
                bytes_to_write.push(b'\n');

                cur_prev_hash = event_hash;
                committed.push(event);
            }

            Self::commit(&mut file, tail.end_pos, &bytes_to_write)?;

            let new_len = tail.end_pos + bytes_to_write.len() as u64;
            let mut idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
            idx.record_appends(file_id, tail.end_pos, new_len, &index_entries);

            Ok(committed)
        })();

        Self::flock_un(&file);
        append_res
    }
}

impl AuditLedgerWriter for FileLedger {
    fn append(
        &self,
        event_type: &str,
        actor: &str,
        payload: &str,
    ) -> Result<AuditEvent, LedgerError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            let detail = format!("payload exceeds {MAX_PAYLOAD_BYTES} bytes");
            return Err(LedgerError::InvalidInput(detail));
        }
        validate_identifiers(event_type, actor)?;
        validate_canonical_payload(payload)?;

        // Precompute payload digest outside lock: O(payload) work before locking
        let digest_hex_str = crate::compute_payload_digest(payload);

        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());

        let (mut file, file_id) = self.open_locked_for_append()?;

        let append_res = (|| -> Result<AuditEvent, LedgerError> {
            let now_ns = Self::current_time_nanos()?;
            let tail = self.prepare_tail(&mut file)?;
            let end_pos = tail.end_pos;
            let (sequence, prev_hash, last_ts) = match tail.last {
                None => (1u64, GENESIS_PREV_HASH.to_string(), None),
                Some(last_ev) => {
                    let next_seq = last_ev.sequence.checked_add(1).ok_or_else(|| {
                        LedgerError::SequenceDiscontinuity(
                            "sequence number overflow at u64::MAX".into(),
                        )
                    })?;
                    let parsed_ts =
                        crate::parse_timestamp_nanos(&last_ev.timestamp).ok_or_else(|| {
                            LedgerError::InvalidTimestamp(format!(
                                "cannot append after malformed tail timestamp: {:?}",
                                last_ev.timestamp
                            ))
                        })?;
                    (next_seq, last_ev.event_hash, Some(parsed_ts))
                }
            };

            // Strictly increasing within the ledger, even if the host clock steps backwards or
            // the previous record was written by the Python package in RFC 3339 form.
            let ts_ns = match last_ts {
                None => now_ns,
                Some(lts) => {
                    let min_ns = lts.checked_add(1).ok_or_else(|| {
                        LedgerError::InvalidTimestamp(
                            "timestamp overflow at u64::MAX nanoseconds".into(),
                        )
                    })?;
                    now_ns.max(min_ns)
                }
            };
            let timestamp = ts_ns.to_string();

            let event_id = format!("ev_{}_{}", self.ledger_id, sequence);
            let event_hash = crate::compute_event_hash_from_digest(
                sequence,
                &event_id,
                &timestamp,
                event_type,
                actor,
                &prev_hash,
                &digest_hex_str,
            );

            let signature = self
                .signing_key
                .as_deref()
                .map(|key| key.try_sign_event_hash(&event_hash))
                .transpose()?;

            let event = AuditEvent {
                sequence,
                event_id,
                timestamp,
                event_type: event_type.to_string(),
                actor: actor.to_string(),
                payload: payload.to_string(),
                prev_hash,
                event_hash,
                signature,
                hash_version: HASH_VERSION,
            };

            let line = event.to_json_line();

            let mut bytes_to_write = Vec::new();
            if tail.needs_newline {
                bytes_to_write.push(b'\n');
            }

            bytes_to_write.extend_from_slice(line.as_bytes());
            bytes_to_write.push(b'\n');

            Self::commit(&mut file, end_pos, &bytes_to_write)?;

            let record_offset = end_pos + u64::from(tail.needs_newline);
            let new_len = end_pos + bytes_to_write.len() as u64;
            let mut idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
            idx.record_appends(file_id, end_pos, new_len, &[(sequence, record_offset)]);

            Ok(event)
        })();

        Self::flock_un(&file);
        append_res
    }
}

impl AuditLedgerReader for FileLedger {
    fn get_event(&self, sequence: u64) -> Result<Option<AuditEvent>, LedgerError> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());

        let Some((mut file, _)) = self.open_regular_readonly("get_event", true)? else {
            return Ok(None);
        };

        Self::flock_sh(&file)?;

        let res = (|| -> Result<Option<AuditEvent>, LedgerError> {
            let meta = file.metadata().map_err(|e| {
                LedgerError::LockError(format!("cannot stat ledger for get_event: {e}"))
            })?;
            let file_id = file_identity(&meta);
            let file_len = meta.len();

            let mut idx = self.index.lock().unwrap_or_else(|p| p.into_inner());
            idx.sync_file(file_id, file_len);
            let seek_offset = idx.seek_offset(sequence, file_len);
            drop(idx);

            file.seek(SeekFrom::Start(seek_offset))
                .map_err(|e| LedgerError::LockError(format!("seek failed: {e}")))?;

            for record in RecordLines::new(BufReader::new(file)) {
                let (_, parsed) =
                    record.map_err(|e| LedgerError::LockError(format!("read line failed: {e}")))?;
                let event = parsed?;
                if event.sequence == sequence {
                    return Ok(Some(event));
                }
                if event.sequence > sequence {
                    return Ok(None);
                }
            }
            Ok(None)
        })();

        // file is consumed by BufReader so flock is released when descriptor drops
        res
    }

    fn head(&self) -> Result<Option<AuditEvent>, LedgerError> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());

        let Some((mut file, _)) = self.open_regular_readonly("head", true)? else {
            return Ok(None);
        };

        Self::flock_sh(&file)?;
        let tail = file
            .seek(SeekFrom::End(0))
            .map_err(|e| LedgerError::LockError(format!("seek end failed: {e}")))
            .and_then(|len| Self::tail_record(&mut file, len));
        Self::flock_un(&file);

        match tail? {
            None => Ok(None),
            Some(line) => Ok(Some(AuditEvent::from_json_line(&line)?)),
        }
    }

    fn all_events(&self) -> Result<Vec<AuditEvent>, LedgerError> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());

        let Some((file, _)) = self.open_regular_readonly("reading", true)? else {
            return Ok(Vec::new());
        };

        Self::flock_sh(&file)?;

        let mut events = Vec::new();

        for record in RecordLines::new(BufReader::new(file)) {
            let (line_no, parsed) =
                record.map_err(|e| LedgerError::LockError(format!("read line failed: {e}")))?;
            let event = parsed
                .map_err(|e| LedgerError::HashMismatch(format!("malformed line {line_no}: {e}")))?;
            events.push(event);
        }

        // The shared lock belongs to `file`, which the record iterator owns; it is released
        // when that iterator drops at the end of the loop. Unlocking a freshly opened descriptor
        // would not touch it.
        Ok(events)
    }
}

impl AuditVerifier for FileLedger {
    /// One pass over the file, parsing and checking each line as it is read: a 50k-record
    /// ledger does not become 50k resident `AuditEvent`s (F3). A line that does not parse
    /// fails the chain at that position (F2).
    fn verify_chain_with(
        &self,
        policy: &VerificationPolicy,
    ) -> Result<ChainVerificationReport, LedgerError> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());

        // A file that is not there is not an intact empty ledger (it may have been deleted, or
        // its volume may not be mounted), so this is an error and never a valid report.
        let (file, _) = self
            .open_regular_readonly("verify", false)?
            .expect("allow_missing=false never returns Ok(None)");
        Self::flock_sh(&file)?;

        let mut io_error = None;
        let mut last_line = 0;
        let records = RecordLines::new(BufReader::new(&file))
            .map_while(|record| match record {
                Ok((line_no, parsed)) => {
                    last_line = line_no;
                    Some((line_no, parsed))
                }
                Err(e) => {
                    io_error = Some(LedgerError::LockError(format!(
                        "read line {} failed: {e}",
                        last_line + 1
                    )));
                    None
                }
            })
            .map(|(line_no, parsed)| {
                parsed.map_err(|e| {
                    LedgerError::InvalidInput(format!("malformed line {line_no}: {e}"))
                })
            });
        let report = policy.verify_stream(records);
        Self::flock_un(&file);
        match io_error {
            Some(e) => Err(e),
            None => report,
        }
    }
}
