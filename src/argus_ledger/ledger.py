"""Append-only audit ledger implementation with file locking and hash chaining."""

from __future__ import annotations

import calendar
import contextlib
import datetime
import errno
import fcntl
import hashlib
import io
import json
import math
import os
import re
import stat
import uuid
import warnings
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Tuple, Union
from . import _lazy, _native
from . import fips as _fips
from .hasher import (
    ECDSA_P384_SCHEME,
    SIGNATURE_SCHEMES,
    _ecdsa_p384_private_key_object,
    _ecdsa_p384_public_from_private,
    _ecdsa_p384_sign_with,
    _signed_message,
    compute_event_hash,
    ecdsa_p384_public_key_bytes,
    ed25519_public_key,
    sign_event_hash,
    sign_event_hash_ed25519,
    verify_event,
    verify_signature,
    verify_signature_ecdsa_p384,
    verify_signature_ed25519,
)
from .constants import CURRENT_HASH_VERSION, GENESIS_PREV_HASH
from .protocols import AuditLedgerReader, AuditLedgerWriter, AuditVerifier, LedgerCorruptionError
from .canonical import (
    MAX_STORED_PAYLOAD_DEPTH,
    canonical_json_bytes,
    validate_event_id,
    validate_identifiers,
    validate_payload,
)
from .timestamps import timestamp_nanos

if TYPE_CHECKING:
    from .models import AuditEvent, ChainAnchor, ChainVerificationReport

#: The three record models, resolved on first use. ``argus_ledger.models`` imports pydantic, most of
#: what importing this package used to cost; ``_append_record`` (the path ``argus-hook`` runs once per
#: tool call) never touches them, so a process that only appends never pays for that import.
__getattr__ = _lazy.models(globals(), "AuditEvent", "ChainAnchor", "ChainVerificationReport")


def _model(name: str) -> Any:
    """A record model as this module holds it: the class, or what a test patched over the name here."""
    try:
        return globals()[name]
    except KeyError:
        return __getattr__(name)


_TAIL_BLOCK = 1 << 16
_U64_MAX = 2**64 - 1

# One framing rule for every reader (tail reader, streaming reader, the Rust readers): records end
# at LF only; these bytes are dropped from both ends of a line; a line that is empty afterwards is
# blank and skipped; any other line is a record and must parse. Bytes such as 0x1C or U+0085 are
# therefore record content, never "blank".
_LINE_PADDING = b" \t\r"
_RECORD_PADDING = b" \t\r\n"


def _tail_record(fd: int, size: Optional[int] = None) -> Optional[bytes]:
    """The last non-blank line of the first ``size`` bytes (default: all) of the file open at ``fd``,
    read backwards: O(record), not O(file)."""
    pos = os.fstat(fd).st_size if size is None else size
    tail = b""
    while pos > 0:
        start = max(0, pos - _TAIL_BLOCK)
        tail = os.pread(fd, pos - start, start) + tail
        pos = start
        record = tail.rstrip(_RECORD_PADDING)
        newline = record.rfind(b"\n")
        if record and (newline >= 0 or pos == 0):
            return record[newline + 1:].strip(_LINE_PADDING)
    return None


def _unterminated_tail(fd: int, size: int) -> Tuple[int, bytes]:
    """The bytes after the last newline of the first ``size`` bytes of the file open at ``fd``, and
    the offset at which they start. Empty when the file ends with a newline."""
    pos = size
    tail = b""
    while pos > 0:
        start = max(0, pos - _TAIL_BLOCK)
        block = os.pread(fd, pos - start, start)
        newline = block.rfind(b"\n")
        if newline >= 0:
            return start + newline + 1, block[newline + 1:] + tail
        tail = block + tail
        pos = start
    return 0, tail


def _fsync_directory(path: str) -> None:
    """Flush the directory at ``path`` so that an entry just created in it survives a crash."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_naming_chain(directory: str) -> None:
    """Flush every directory from ``directory`` up to the root of its filesystem.

    ``fsync`` on a file makes its contents durable, not its name: the name lives as an entry of
    its directory, that directory's name as an entry of its parent, and so on to the mount root.
    There is no way to ask the kernel whether an entry is already durable, so a writer killed
    between the syscall that created the file (or one of its directories) and the flush — the
    lock wait in ``_open_locked_for_append`` can block arbitrarily long behind another writer,
    and a watchdog or OOM kill in that window is realistic — a writer whose flush failed, or
    another racing it to the same path, leaves the name unflushed for ever, and no later call
    can tell. The chain is therefore flushed on every append, not by the call that created
    anything: an append that has fsynced its record has also made the path naming it durable.

    Stops without error at the filesystem root, at a device boundary (``directory`` or one of
    its ancestors is a mount point, whose own name is another filesystem's to keep) and at any
    directory that cannot be opened. A flush that is attempted and fails raises: an append
    that could not make its own name durable must not report success.
    """
    try:
        device = os.stat(directory).st_dev
    except OSError:
        return
    child = directory
    while True:
        try:
            fd = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            return  # nothing this process can flush at or above an unopenable directory
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        parent = os.path.dirname(child)
        if parent == child:
            return  # the filesystem root: its own name is not this filesystem's to keep
        try:
            if os.stat(parent).st_dev != device:
                return  # child is a mount point; its name lives on another filesystem
        except OSError:
            return
        child = parent


def _make_directories(directory: str) -> None:
    """Create ``directory`` and its missing parents owner-only (0700), and flush the parent of each
    one created. ``os.makedirs`` applies its mode to the last directory only, so each is made here.

    The flushes happen before the caller goes on to create the ledger file, so a flush that
    fails fails the append before the file exists. They cover only what this call created:
    directories an interrupted earlier writer left behind are flushed by
    ``_fsync_naming_chain``, which every append runs over the whole chain regardless of who
    created what."""
    created: List[str] = []
    probe = directory
    while not os.path.isdir(probe):
        created.append(probe)
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    for made in reversed(created):
        try:
            os.mkdir(made, 0o700)
        except FileExistsError:
            if not os.path.isdir(made):
                raise
    for made in created:
        _fsync_directory(os.path.dirname(made))


def _monotonic_utc_iso(last_instant: Optional[int]) -> str:
    """Current UTC time as RFC 3339, forced at least one microsecond past ``last_instant`` (ns)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    if last_instant is not None:
        now_ns = (calendar.timegm(now.timetuple()) * 1_000_000 + now.microsecond) * 1000
        floor_ns = last_instant + 1
        if floor_ns > _U64_MAX:
            raise LedgerCorruptionError(
                "Timestamp overflow: cannot advance past u64::MAX nanoseconds"
            )
        if now_ns < floor_ns:
            # Round up to the next whole microsecond so the emitted (microsecond) text is still
            # strictly after a nanosecond-resolution Rust record, using exact integer arithmetic.
            floor_us = -(-floor_ns // 1000)
            if floor_us * 1000 > _U64_MAX:
                raise LedgerCorruptionError(
                    "Timestamp overflow: cannot advance past u64::MAX nanoseconds"
                )
            secs, us = divmod(floor_us, 1_000_000)
            now = datetime.datetime.fromtimestamp(secs, datetime.timezone.utc).replace(
                microsecond=us
            )
    return now.isoformat()


def _count_records_fd(fd: int) -> int:
    """Number of non-blank lines in the file open at ``fd`` (via ``pread``), for error messages only."""
    size = os.fstat(fd).st_size
    count = 0
    pos = 0
    carry = b""
    while pos < size:
        chunk = os.pread(fd, min(_TAIL_BLOCK, size - pos), pos)
        if not chunk:
            break
        pos += len(chunk)
        parts = (carry + chunk).split(b"\n")
        carry = parts.pop()
        for line in parts:
            if line.strip(_RECORD_PADDING):
                count += 1
    if carry.strip(_RECORD_PADDING):
        count += 1
    return count


def _count_records(path: str) -> int:
    """Number of non-blank lines, for error messages only (no symlink following)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LedgerCorruptionError(f"Ledger path {path} is a symbolic link") from exc
        raise
    try:
        _require_regular_file(fd, path)
        return _count_records_fd(fd)
    finally:
        os.close(fd)


# Group and other permission bits: a ledger file holds audit payloads and is kept owner-only.
_GROUP_OTHER_BITS = 0o077
# A writer that keeps finding a different file at the path after taking the lock gives up after this.
_REOPEN_ATTEMPTS = 16


def _restrict_to_owner(fd: int, path: str) -> None:
    """Remove group/other permission bits from the file open at ``fd`` before anything is written to it.

    The constructor creates the file 0600, but the file at the path can be replaced while a writer runs
    (log rotation that creates a fresh file, an operator's ``touch`` under umask 022, another tool).
    Raises ``PermissionError`` rather than write a payload into a file that group or others can read."""
    mode = stat.S_IMODE(os.fstat(fd).st_mode)
    if mode & _GROUP_OTHER_BITS:
        try:
            os.fchmod(fd, mode & ~_GROUP_OTHER_BITS)
        except OSError as exc:
            raise PermissionError(
                f"Ledger file {path} is accessible to group or others (mode {mode:o}) and cannot be made "
                f"owner-only: {exc}; refusing to append"
            ) from exc


def _require_regular_file(fd: int, path: str) -> os.stat_result:
    """``fstat`` of the descriptor, refusing anything but a regular file (a directory, a FIFO, a
    device): such a path is not a ledger, and reading or appending to it would raise, hang, or
    write somewhere that is not a file."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise LedgerCorruptionError(f"Ledger path {path} is not a regular file")
    return st


def _ledger_path(ledger_path: Any) -> str:
    """The absolute ``str`` path of a ``str``, ``bytes`` or ``os.PathLike`` ledger path.

    ``bytes`` are decoded with ``os.fsdecode``, so every name derived from the path (the torn-tail
    sidecar) is a real path, not the ``repr`` of one. An empty path would resolve to the working
    directory and is refused."""
    try:
        raw = os.fspath(ledger_path)
    except TypeError:
        raise TypeError(
            f"ledger_path must be a str, bytes or os.PathLike, not {type(ledger_path).__name__}"
        ) from None
    text = os.fsdecode(raw)
    if not text:
        raise ValueError("ledger_path must not be empty")
    if "\x00" in text:
        raise ValueError("ledger_path must not contain a NUL byte")
    return os.path.abspath(text)


def _key_bytes(name: str, key: Any) -> Optional[bytes]:
    """``bytes`` of a key given as bytes-like, ``None`` for no key; a ``str`` (a key file read in
    text mode) or any other type is refused here rather than raising inside a verifier later."""
    if key is None:
        return None
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes, not {type(key).__name__}")
    return bytes(key)


# Longest file name the sidecar may have (NAME_MAX on Linux and macOS).
_MAX_NAME_BYTES = 255


def _sidecar_path(ledger_path: str, offset: int, stamp: str) -> str:
    """``<ledger>.torn-<offset>-<stamp>`` in the ledger's directory. When that name would exceed
    ``_MAX_NAME_BYTES``, the ledger's own name is cut and a digest of the full name added, so a
    long (valid) ledger name still has a sidecar its torn tail can be saved to."""
    directory, name = os.path.split(ledger_path)
    suffix = f".torn-{offset}-{stamp}"
    if len(os.fsencode(name + suffix)) <= _MAX_NAME_BYTES:
        return os.path.join(directory, name + suffix)
    digest = "~" + hashlib.sha256(os.fsencode(name)).hexdigest()[:16]
    budget = _MAX_NAME_BYTES - len(os.fsencode(digest + suffix))
    prefix = name
    while prefix and len(os.fsencode(prefix)) > budget:
        prefix = prefix[:-1]
    return os.path.join(directory, prefix + digest + suffix)


# Every record either writer emits starts with these bytes (the Python model and the Rust wire
# struct both serialise ``sequence`` first). An unterminated tail is set aside as a torn append
# only if it is such a record cut short: bytes that are not were never a record of this package.
_RECORD_START = b'{"sequence":'


def _is_torn_record(fragment: bytes) -> bool:
    return fragment.startswith(_RECORD_START) or _RECORD_START.startswith(fragment)


class _PrefixReader(io.RawIOBase):
    """The first ``size`` bytes of the file open at ``fd``, read with ``pread``.

    The file is append-only, so those bytes never change once a snapshot has taken ``size`` under the
    shared lock, and bytes appended later are never returned."""

    def __init__(self, fd: int, size: int) -> None:
        super().__init__()
        self._fd = fd
        self._size = size
        self._pos = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        want = min(len(buffer), self._size - self._pos)
        if want <= 0:
            return 0
        chunk = os.pread(self._fd, want, self._pos)
        buffer[: len(chunk)] = chunk
        self._pos += len(chunk)
        return len(chunk)


def _snapshot_lines(path: str) -> Iterator[bytes]:
    """Yield the lines of the file at ``path`` as it stood at one instant, holding no lock between yields.

    The shared lock is held while the file size is read. If the file ends with an unterminated tail
    (last byte != LF), that tail is also read under LOCK_SH so a concurrent writer that truncates
    and overwrites the torn tail after LOCK_SH is dropped cannot corrupt this reader. Everything
    before the last LF is strictly immutable under append-only writers and is streamed via
    ``_PrefixReader`` without holding a lock, so a caller that appends while iterating or never
    finishes cannot block or self-deadlock a writer. Lines are split at LF only: text mode would
    also end a record at a bare CR, and would raise on invalid UTF-8 instead of leaving it to the
    record parser."""
    try:
        # O_NOFOLLOW: never follow a symlink planted at the ledger path.
        # O_NONBLOCK: opening a FIFO planted at the path must not hang the reader; it is refused below.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LedgerCorruptionError(f"Ledger path {path} is a symbolic link") from exc
        raise
    reader: Optional[io.BufferedReader] = None
    try:
        _require_regular_file(fd, path)
        fcntl.flock(fd, fcntl.LOCK_SH)
        try:
            size = os.fstat(fd).st_size
            prefix_size = size
            tail_bytes = b""
            if size > 0 and os.pread(fd, 1, size - 1) != b"\n":
                prefix_size, tail_bytes = _unterminated_tail(fd, size)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
        if prefix_size > 0:
            reader = io.BufferedReader(_PrefixReader(fd, prefix_size), buffer_size=_TAIL_BLOCK)
            yield from reader
        if tail_bytes:
            yield tail_bytes
    finally:
        if reader is not None:
            reader.close()  # closes the wrappers only; the descriptor is closed below
        os.close(fd)


_STRING_MEMBERS = ("event_id", "timestamp", "event_type", "actor", "prev_hash", "event_hash")
_REQUIRED_MEMBERS = frozenset(_STRING_MEMBERS + ("sequence", "payload"))
_RECORD_MEMBERS = _REQUIRED_MEMBERS | {"signature", "hash_version"}
# Longest integer token read from a stored record (the Rust crate's ``MAX_INTEGER_DIGITS``).
_MAX_INTEGER_DIGITS = 4300
_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"', re.DOTALL)
_JSON_BRACKET = re.compile(r"[\[\]{}]")
_SURROGATE_ESCAPE = re.compile(r"\\u[dD][89a-fA-F]")


def _unique_members(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Build one JSON object, refusing a repeated key: ``json.loads`` would keep the last value and
    another reader the first, and neither hash covers the one that was dropped."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("an object repeats a key")
    return obj


def _stored_int(token: str) -> int:
    # ``-0`` reads as the integer 0 here and as a float elsewhere; no writer emits it.
    if token == "-0":
        raise ValueError("integer token -0")
    if len(token) - token.startswith("-") > _MAX_INTEGER_DIGITS:
        raise ValueError(f"integer has more than {_MAX_INTEGER_DIGITS} digits")
    return int(token)


def _stored_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("float outside the range of a double")
    return value


def _not_json(token: str) -> Any:
    raise ValueError(f"{token} is not JSON")


def _nesting_depth(text: str) -> int:
    """Deepest object/array nesting in ``text``, counted without recursion."""
    depth = deepest = 0
    for bracket in _JSON_BRACKET.findall(_JSON_STRING.sub("", text)):
        if bracket in "[{":
            depth += 1
            deepest = max(deepest, depth)
        else:
            depth -= 1
    return deepest


def _parse_record_fields(record: Union[str, bytes]) -> Dict[str, Any]:
    """Parse one stored record into its members: the one parse shared by ``head()``, the readers and
    the writer's tail gate, so the writer never extends a record its own reader rejects. Any failure
    propagates. Standard library only; ``_parse_record`` wraps the result in an ``AuditEvent``.

    The rules are those of the Rust ``AuditEvent::from_json_line``, so both verifiers refuse the same
    lines: valid UTF-8; one JSON object with no line break inside it; exactly the members a writer
    emits, once each (an unknown or repeated member is text no hash or signature covers); ``sequence``
    and ``hash_version`` as integer tokens; the payload an object nested at most
    ``MAX_STORED_PAYLOAD_DEPTH`` levels with no repeated key at any depth, no ``-0`` integer, no
    non-finite number and no unpaired surrogate escape."""
    text = record if isinstance(record, str) else bytes(record).decode("utf-8")
    text = text.strip(" \t\r\n")
    if "\r" in text or "\n" in text:
        raise ValueError("line break inside a record")
    if not text.startswith("{"):
        raise ValueError("a record must be a JSON object")
    # The payload object is level 1 and sits one level inside the record. Counted before parsing:
    # ``json.loads`` recurses, and where it gives up depends on the caller's stack.
    limit = MAX_STORED_PAYLOAD_DEPTH + 1
    if text.count("{") + text.count("[") > limit and _nesting_depth(text) > limit:
        raise ValueError(f"payload is nested deeper than {MAX_STORED_PAYLOAD_DEPTH} levels")
    obj = json.loads(
        text,
        object_pairs_hook=_unique_members,
        parse_int=_stored_int,
        parse_float=_stored_float,
        parse_constant=_not_json,
    )
    if _SURROGATE_ESCAPE.search(text):
        # ``json.loads`` keeps an unpaired surrogate escape; it has no UTF-8 form to hash.
        json.dumps(obj, ensure_ascii=False).encode("utf-8")
    unknown = sorted(set(obj) - _RECORD_MEMBERS)
    if unknown:
        raise ValueError(f"unknown member {unknown[0]!r}")
    missing = sorted(_REQUIRED_MEMBERS - set(obj))
    if missing:
        raise ValueError(f"missing member {missing[0]!r}")
    for name in _STRING_MEMBERS:
        if type(obj[name]) is not str:
            raise ValueError(f"{name} must be a string")
    if type(obj["sequence"]) is not int or not 0 <= obj["sequence"] <= _U64_MAX:
        raise ValueError("sequence must be an unsigned 64-bit integer")
    if type(obj["payload"]) is not dict:
        raise ValueError("payload must be a JSON object")
    if obj.get("signature") is not None and type(obj["signature"]) is not str:
        raise ValueError("signature must be a string or null")
    if "hash_version" in obj and (type(obj["hash_version"]) is not int or obj["hash_version"] not in (1, 2)):
        raise ValueError(f"unsupported hash_version {obj['hash_version']!r}")
    return obj


def _parse_record(record: Union[str, bytes]) -> AuditEvent:
    """``_parse_record_fields`` as an ``AuditEvent``. The model adds one rule to the member checks
    above: ``sequence`` is at least 1."""
    AuditEvent = _model("AuditEvent")

    return AuditEvent.model_validate(_parse_record_fields(record))


def _parse_tail_fields(record: Union[str, bytes]) -> Dict[str, Any]:
    """The writer's tail gate: accepts exactly the lines ``_parse_record`` accepts, without building
    the model (``tests/test_fast_append.py`` holds the two to the same verdict)."""
    obj = _parse_record_fields(record)
    if obj["sequence"] < 1:
        raise ValueError("sequence must be at least 1")
    return obj


def _is_record(line: bytes) -> bool:
    try:
        _parse_tail_fields(line)
    except Exception:
        return False
    return True


#: Member order of a stored record: the order ``AuditEvent`` declares its fields in, which is the
#: order every earlier release wrote.
_RECORD_ORDER = (
    "sequence", "event_id", "timestamp", "event_type", "actor", "payload", "prev_hash", "event_hash",
    "signature", "hash_version",
)


def _record_json(record: Dict[str, Any]) -> str:
    """One record as the line a writer stores: compact JSON, members in ``_RECORD_ORDER``, non-ASCII
    text as UTF-8. Byte-identical to ``AuditEvent(**record).model_dump_json()``, which earlier
    releases wrote (held to that by ``tests/test_fast_append.py``)."""
    return json.dumps(
        {name: record[name] for name in _RECORD_ORDER},
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def _restore_length(fd: int, size: int, cause: BaseException) -> None:
    """Cut the file open (and exclusively locked) at ``fd`` back to ``size`` after a failed append.

    Returns when the bytes of the failed append are gone, so the caller can re-raise ``cause``. If
    they cannot be removed, raises ``LedgerCorruptionError`` saying so: the caller must not take the
    original error to mean that nothing was written."""
    try:
        os.ftruncate(fd, size)
    except OSError as exc:
        raise LedgerCorruptionError(
            f"append failed ({cause}) and what it wrote could not be removed ({exc}): the ledger tail "
            f"needs recovery; bytes from offset {size} on are not an acknowledged record"
        ) from cause
    try:
        os.fsync(fd)  # best effort: the append has already failed and is reported as such
    except OSError:
        pass


# Any PEM private key block (PKCS#8, encrypted PKCS#8, SEC1 EC, RSA, DSA, OpenSSH, ...): such a file
# is never an HMAC secret, and taking its bytes as one hides a configuration mistake.
_PEM_PRIVATE_KEY_LINE = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")


class AppendOnlyLedger(AuditLedgerWriter, AuditLedgerReader, AuditVerifier):
    """Append-only audit ledger backed by a JSON-L file with POSIX file locking."""

    def __init__(
        self,
        ledger_path: str,
        signing_key: Optional[bytes] = None,
        *,
        require_signature: bool = False,
        use_ed25519: bool = False,
        verify_key: Optional[bytes] = None,
        require_fips: Optional[bool] = None,
        signature_scheme: Optional[str] = None,
        tighten_mode: bool = True,
    ) -> None:
        """``signing_key``: when set, every event is signed, with HMAC-SHA256 under this secret or, with
        ``use_ed25519=True``, with Ed25519 under this 32-byte private seed; verification then fails for an
        event whose signature is missing, wrong or in the other scheme. Rewriting the whole chain then needs
        the key, not just the file.

        ``verify_key``: a 32-byte Ed25519 public key, to check an Ed25519-signed ledger without its private
        key. Such a ledger checks Ed25519 signatures only and cannot append. Never pass a public key as
        ``signing_key``: that is an HMAC secret, and anyone who knows the public key could sign with it.

        ``signature_scheme`` names the scheme outright: ``"hmac"``, ``"ed25519"`` or
        ``"ecdsa-p384-sha384"``. Left at ``None``, the scheme follows from the other arguments as it
        always has (HMAC for a ``signing_key``, Ed25519 with ``use_ed25519=True`` or a ``verify_key``).
        With ``"ecdsa-p384-sha384"`` (ECDSA over NIST P-384 with SHA-384), ``signing_key`` is an
        unencrypted PEM PKCS#8 private key (``-----BEGIN PRIVATE KEY-----``) and ``verify_key`` is the
        public key as a PEM SubjectPublicKeyInfo (``-----BEGIN PUBLIC KEY-----``) or as the 97-byte
        uncompressed SEC1 point. A key on another curve, a compressed point, a point off the curve, or
        a public key given as ``signing_key`` is refused when the ledger is opened. This is the
        asymmetric scheme a FIPS provider that leaves Ed25519 out still offers.

        ``require_signature=True`` refuses to open without a key. Constructing a ledger creates nothing:
        the file and its missing directories are created owner-only (0600 and 0700) by the first ``append()``, so
        a process that only reads or verifies never brings a ledger into existence. An existing file that
        group or others can access is made owner-only when the ledger is opened (best effort) and before
        each append (or the append is refused). ``tighten_mode=False`` leaves the mode alone at opening,
        for a reader that must change nothing about the file (``argus-verify-py``, ``argus-mcp``).

        ``require_fips=True`` (or ``ARGUS_REQUIRE_FIPS=1`` when the argument is left at ``None``) refuses
        to open, with :class:`argus_ledger.fips.FipsRequiredError`, unless ``hashlib``'s OpenSSL
        requires FIPS and computes SHA-256 under that requirement, the ``cryptography`` package's
        OpenSSL (when that package is installed, whichever signature the ledger uses) reports FIPS
        mode too, and Ed25519 or ECDSA P-384 is offered under it when the ledger uses it
        (:mod:`argus_ledger.fips` says what the check can and cannot see). Such a
        ledger verifies through the native extension only when the extension was built against OpenSSL
        and reports the FIPS provider; otherwise it verifies in Python. Off by default, and nothing
        changes when it is off.

        ``ledger_path`` is a ``str``, ``bytes`` (decoded with ``os.fsdecode``) or ``os.PathLike``, and not
        empty. Keys are bytes; a ``str`` key is refused with ``TypeError``. ``append()`` writes only to a
        regular file at the path itself: a symbolic link, directory, FIFO or device there is refused.
        """
        signing_key = _key_bytes("signing_key", signing_key)
        verify_key = _key_bytes("verify_key", verify_key)
        if signature_scheme is not None and signature_scheme not in SIGNATURE_SCHEMES:
            raise ValueError(
                f"unknown signature_scheme {signature_scheme!r}; expected one of {SIGNATURE_SCHEMES}"
            )
        if signing_key is not None and verify_key is not None:
            raise ValueError("pass signing_key (to sign) or verify_key (to check signatures), not both")
        if require_signature and not (signing_key or verify_key):
            raise ValueError("require_signature=True needs a signing_key or a verify_key")
        if signature_scheme is not None and signing_key is None and verify_key is None:
            raise ValueError(f"signature_scheme={signature_scheme!r} needs a signing_key or a verify_key")
        if use_ed25519 and signature_scheme not in (None, "ed25519"):
            raise ValueError(f"use_ed25519=True contradicts signature_scheme={signature_scheme!r}")
        if signature_scheme == "hmac" and verify_key is not None:
            raise ValueError("an HMAC ledger has no verify_key: it checks signatures with its signing_key")
        ecdsa_p384 = signature_scheme == ECDSA_P384_SCHEME
        use_ed25519 = use_ed25519 or (signature_scheme == "ed25519" and signing_key is not None)
        self._ecdsa_p384_private_key: Any = None
        ecdsa_p384_public: Optional[bytes] = None
        if ecdsa_p384:
            # Before the FIPS check and before any key is parsed: a host whose provider has no
            # P-384 should say so, not report a key it could not load.
            self._require_fips = _fips.required(require_fips)
            if self._require_fips:
                _fips.check(ecdsa_p384=True)
            if signing_key is not None:
                self._ecdsa_p384_private_key = _ecdsa_p384_private_key_object(signing_key)
                ecdsa_p384_public = _ecdsa_p384_public_from_private(self._ecdsa_p384_private_key)
            else:
                ecdsa_p384_public = ecdsa_p384_public_key_bytes(verify_key)
        else:
            if signing_key is not None and len(signing_key) < 16:
                raise ValueError("signing_key must be at least 16 bytes")
            if signing_key is not None and signing_key.lstrip(b" \t\r\n").startswith(b"-----BEGIN PUBLIC KEY-----"):
                # An HMAC keyed with a public key, or an Ed25519 seed read from one, is a
                # signature anyone can make.
                raise ValueError(
                    "signing_key is a PEM public key, which is not a secret; to check ECDSA P-384 "
                    "signatures pass it as verify_key with signature_scheme='ecdsa-p384-sha384'"
                )
            if signing_key is not None and _PEM_PRIVATE_KEY_LINE.match(signing_key.lstrip(b" \t\r\n")):
                # Without signature_scheme='ecdsa-p384-sha384', a PEM private key would be used as
                # raw HMAC key material instead of signing with ECDSA P-384.
                raise ValueError(
                    "signing_key is a PEM private key; to sign with ECDSA P-384 pass "
                    "signature_scheme='ecdsa-p384-sha384' (raw HMAC secrets must not be PEM key files)"
                )
            if use_ed25519:
                if signing_key is None or len(signing_key) != 32:
                    raise ValueError("use_ed25519=True requires a 32-byte Ed25519 seed/private key")
            if verify_key is not None and len(verify_key) != 32:
                raise ValueError(
                    "verify_key must be a 32-byte Ed25519 public key (for an ECDSA P-384 public key, "
                    "pass signature_scheme='ecdsa-p384-sha384')"
                )
            self._require_fips = _fips.required(require_fips)
            if self._require_fips:
                _fips.check(ed25519=use_ed25519 or verify_key is not None)
        self._key = signing_key
        self._use_ed25519 = use_ed25519
        self._signed = signing_key is not None or verify_key is not None
        # The scheme this ledger signs with and checks: None for an unsigned ledger.
        self._scheme: Optional[str] = None
        if ecdsa_p384:
            self._scheme = ECDSA_P384_SCHEME
        elif use_ed25519 or verify_key is not None:
            self._scheme = "ed25519"
        elif signing_key is not None:
            self._scheme = "hmac"
        # Derived once: verification then needs one signature check per event, not a key derivation.
        self._ed25519_public_key = (
            None
            if ecdsa_p384
            else (ed25519_public_key(signing_key) if use_ed25519 and signing_key is not None else verify_key)
        )
        self._ecdsa_p384_public_key = ecdsa_p384_public
        self.ledger_path = _ledger_path(ledger_path)
        # Like the Rust FileLedger::open (which resets the mode to 0600, best effort), records already
        # in the file are kept owner-only: group/other bits are cleared, owner bits are left alone.
        # Best effort here (a verifier may open a file it does not own, or one that does not exist);
        # append() insists. Only a regular file at the path itself is changed: the descriptor is
        # opened without following a symlink, so opening a ledger never changes the mode of a file
        # a link points to, wherever that is.
        fd = None
        if tighten_mode:
            try:
                fd = os.open(self.ledger_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError:
                pass
        if fd is not None:
            try:
                st = os.fstat(fd)
                mode = stat.S_IMODE(st.st_mode)
                if stat.S_ISREG(st.st_mode) and mode & _GROUP_OTHER_BITS:
                    os.fchmod(fd, mode & ~_GROUP_OTHER_BITS)
            except OSError:
                pass
            finally:
                os.close(fd)

    @staticmethod
    def load_key(path: str) -> bytes:
        """Read a signing key from a regular file that only its owner can access.

        The bytes are returned exactly as stored: keys are raw bytes, and a random seed can begin or
        end with a whitespace byte. The mode is checked on the opened descriptor, so it is the mode
        of the file read, and a symlink, FIFO or device at the path is refused instead of read
        (or waited on)."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"Key file {path} is a symbolic link") from exc
            raise
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Key file {path} is not a regular file")
            mode = st.st_mode & 0o777
            if mode & 0o077:
                raise PermissionError(f"Key file {path} is readable by group or others (mode {mode:o}); chmod 600 it.")
            return fh.read()

    def _open_locked_for_append(self) -> int:
        """Return a descriptor for the file now at ``ledger_path``, opened for appending and held under LOCK_EX.

        A missing file is created owner-only (0600) whatever the umask, along with its missing
        directories: a writer that outlives the file it was constructed for (rotated away, moved aside,
        deleted) must not recreate it readable by group or others. The naming chain — the ledger's
        directory and every directory above it up to the filesystem's root — is flushed on every
        append, not only by the call that created the file: a writer killed between the create and the
        flush (the lock wait below can block arbitrarily long behind another writer), one whose flush
        failed, or another racing it to the same path leaves the name unflushed, and no later call can
        tell. Without that a crash can lose the new file's name while its records were fsynced. The
        lock is a lock on one file, not on the path, so after it is granted the descriptor is checked
        to still be the file at the path; a writer that waited across a rotation would otherwise
        append to the rotated file. Group/other bits on the file are then removed, or the append
        refused."""
        directory = os.path.dirname(self.ledger_path)
        # O_NOFOLLOW: a symlink planted at the path would redirect the records (and the fchmod
        # below) to whatever file it names. O_NONBLOCK only keeps a FIFO from blocking the open;
        # anything but a regular file is refused once the descriptor is held.
        flags = os.O_RDWR | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        for _ in range(_REOPEN_ATTEMPTS):
            try:
                fd = os.open(self.ledger_path, flags)
            except FileNotFoundError:
                _make_directories(directory)
                try:
                    fd = os.open(self.ledger_path, flags | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    continue  # another writer created it in between; open that file
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise LedgerCorruptionError(
                        f"Ledger path {self.ledger_path} is a symbolic link; refusing to append through it"
                    ) from exc
                if exc.errno == errno.EISDIR:
                    raise LedgerCorruptionError(f"Ledger path {self.ledger_path} is not a regular file") from exc
                raise
            try:
                _require_regular_file(fd, self.ledger_path)
                fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
                fcntl.flock(fd, fcntl.LOCK_EX)
                held = os.fstat(fd)
                try:
                    current = os.lstat(self.ledger_path)
                except FileNotFoundError:
                    current = None
                if current is not None and (current.st_dev, current.st_ino) == (held.st_dev, held.st_ino):
                    _restrict_to_owner(fd, self.ledger_path)
                    # Tied to the file, not to the call that created it: whether this append
                    # created anything or not, the chain that names the ledger is made durable
                    # before any record is written, so a failed flush fails the append with
                    # the file unchanged.
                    _fsync_naming_chain(directory)
                    return fd
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)  # releases the lock on the file that is no longer at the path; reopen
        raise OSError(
            errno.EAGAIN,
            f"Ledger file {self.ledger_path} was replaced {_REOPEN_ATTEMPTS} times while waiting for its lock",
        )

    def append(
        self,
        event_type: str,
        actor: str,
        payload: Dict[str, Any],
        event_id: Optional[str] = None,
    ) -> AuditEvent:
        AuditEvent = _model("AuditEvent")   # before the write: a failed import must not leave a record

        return AuditEvent(**self._append_record(event_type, actor, payload, event_id, _warn_stacklevel=4))

    def _append_record(
        self,
        event_type: str,
        actor: str,
        payload: Dict[str, Any],
        event_id: Optional[str] = None,
        *,
        _warn_stacklevel: int = 3,
    ) -> Dict[str, Any]:
        """Everything ``append`` does, returning the stored record as a dict instead of an
        ``AuditEvent``. This is the only writer: ``append`` wraps its result. It uses the standard
        library alone (signing aside), so a short-lived process that only appends, such as
        ``argus-hook``, does not import pydantic. ``_warn_stacklevel`` keeps a torn-tail warning
        pointed at the code that asked for the append, through either entry."""
        if self._key is None and (self._ed25519_public_key is not None or self._ecdsa_p384_public_key is not None):
            raise PermissionError("this ledger was opened with verify_key: it can check signatures but not append")
        # Same gates as the Rust writer, before anything is locked or written. A caller's event_id
        # follows the actor grammar; the Rust writer always generates its own.
        validate_identifiers(event_type, actor)
        if event_id is None:
            eid = str(uuid.uuid4())
        else:
            validate_event_id(event_id)
            eid = event_id
        validate_payload(payload)
        # What is hashed, signed and stored is the payload as a JSON reader will see it: keys as
        # strings (validate_payload keeps only integer keys whose order does not change), and
        # a private copy, so the record is the one the hash covers.
        payload = json.loads(canonical_json_bytes(payload))

        fd = self._open_locked_for_append()
        try:
            size = os.fstat(fd).st_size
            # Bytes after the last newline that are not a record are what a writer killed in the
            # middle of an append leaves behind. They are set aside below, once the record before
            # them has passed the tail gate; a complete record that lost only its newline is kept.
            torn_at, fragment = _unterminated_tail(fd, size)
            torn = bool(fragment.strip(_LINE_PADDING)) and not _is_record(fragment)
            if torn and not _is_torn_record(fragment):
                # Not the start of a record either writer emits: the file holds something other
                # than a ledger (or was edited), and removing those bytes would destroy it.
                raise LedgerCorruptionError(
                    f"Cannot append to ledger: the bytes after the last newline (offset {torn_at}) are "
                    f"not a record or the start of one; nothing was changed"
                )
            tail = _tail_record(fd, torn_at if torn else size)

            last_instant: Optional[int] = None
            if tail is None:
                sequence = 1
                prev_hash = GENESIS_PREV_HASH
            else:
                # The tail must be a record head() accepts, and its timestamp must parse: the
                # strictly-increasing floor below is taken from it, and verify_chain() rejects a
                # malformed timestamp. Extending (and signing onto) a tail the reader or the
                # verifier rejects would chain new records to a head nobody can confirm.
                try:
                    last = _parse_tail_fields(tail)
                except Exception as exc:
                    raise LedgerCorruptionError(
                        "Cannot append to ledger with corrupted tail record at line "
                        f"{_count_records_fd(fd)}: {exc}"
                    ) from exc
                last_instant = timestamp_nanos(last["timestamp"])
                if last_instant is None:
                    raise LedgerCorruptionError(
                        "Cannot append to ledger with corrupted tail record at line "
                        f"{_count_records_fd(fd)}: malformed timestamp {last['timestamp']!r}"
                    )
                if last["sequence"] >= _U64_MAX:
                    raise LedgerCorruptionError(
                        "Sequence overflow: cannot advance past u64::MAX"
                    )
                sequence = last["sequence"] + 1
                prev_hash = last["event_hash"]

            if torn:
                self._set_aside_torn_tail(fd, torn_at, fragment, _warn_stacklevel)
                size = torn_at

            # Strictly increasing within the ledger even if the host clock steps backwards
            # (seen in production: 47 decreasing transitions in 34k records). The guard is
            # taken under the lock so two writers cannot pick the same instant. Format is
            # unchanged: RFC 3339 UTC, explicit +00:00, microsecond resolution.
            now_ts = _monotonic_utc_iso(last_instant)

            event_hash = compute_event_hash(
                sequence=sequence,
                event_id=eid,
                timestamp=now_ts,
                event_type=event_type,
                actor=actor,
                prev_hash=prev_hash,
                payload=payload,
                hash_version=CURRENT_HASH_VERSION,
            )

            if self._key:
                if self._ecdsa_p384_private_key is not None:
                    sig = _ecdsa_p384_sign_with(
                        self._ecdsa_p384_private_key, _signed_message(event_hash, CURRENT_HASH_VERSION)
                    )
                elif self._use_ed25519:
                    sig = sign_event_hash_ed25519(event_hash, self._key, hash_version=CURRENT_HASH_VERSION)
                else:
                    sig = sign_event_hash(event_hash, self._key, hash_version=CURRENT_HASH_VERSION)
            else:
                sig = None

            record = {
                "sequence": sequence,
                "event_id": eid,
                "timestamp": now_ts,
                "event_type": event_type,
                "actor": actor,
                "payload": payload,
                "prev_hash": prev_hash,
                "event_hash": event_hash,
                "signature": sig,
                "hash_version": CURRENT_HASH_VERSION,
            }

            # A record whose trailing newline was lost (torn write, manual edit) must not absorb
            # this one: both would become one malformed line.
            separator = "" if size == 0 or os.pread(fd, 1, size - 1) == b"\n" else "\n"
            data = memoryview((separator + _record_json(record) + "\n").encode("utf-8"))
            try:
                while data:  # O_APPEND: every write lands at the end of the file
                    data = data[os.write(fd, data):]
                os.fsync(fd)
            except BaseException as exc:
                # The caller is told the append failed, so no part of the record may stay: a
                # partial one blocks every later append, and a complete one that was written but
                # not flushed would be an event the caller retries and so records twice.
                _restore_length(fd, size, exc)
                raise
            return record
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _set_aside_torn_tail(self, fd: int, offset: int, fragment: bytes, stacklevel: int = 3) -> None:
        """Remove an incomplete record from the end of the file open (and exclusively locked) at ``fd``.

        ``fragment`` is everything after the last newline, starting at ``offset``. It is first copied
        to ``<ledger>.torn-<offset>-<UTC time>`` (0600, fsynced) in the ledger's directory, the ledger's
        name shortened if the whole would exceed NAME_MAX; if that copy
        cannot be written nothing is removed. Only ``append()`` calls this. Readers and verifiers never
        repair a file: they keep reporting the fragment as a malformed record until a writer runs."""
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        sidecar = _sidecar_path(self.ledger_path, offset, stamp)
        try:
            side_fd = os.open(sidecar, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            try:
                view = memoryview(fragment)
                while view:
                    view = view[os.write(side_fd, view):]
                os.fsync(side_fd)
            finally:
                os.close(side_fd)
            _fsync_directory(os.path.dirname(sidecar))
        except OSError as exc:
            raise LedgerCorruptionError(
                f"Cannot append to ledger with an incomplete record at byte {offset}: saving it to "
                f"{sidecar} failed ({exc}); nothing was removed"
            ) from exc
        try:
            os.ftruncate(fd, offset)
            os.fsync(fd)
        except OSError as exc:
            raise LedgerCorruptionError(
                f"Cannot append to ledger with an incomplete record at byte {offset}: it was saved to "
                f"{sidecar} but could not be removed ({exc}); the tail needs recovery"
            ) from exc
        warnings.warn(
            f"removed {len(fragment)} bytes of an incomplete record at byte {offset} of "
            f"{self.ledger_path}; they are kept in {sidecar}",
            UserWarning,
            stacklevel=stacklevel,
        )

    def head(self) -> Optional[AuditEvent]:
        _model("AuditEvent")   # here, not under the handler below: a failed import is not a corrupt record
        try:
            fd = os.open(self.ledger_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise LedgerCorruptionError(f"Ledger path {self.ledger_path} is a symbolic link") from exc
            raise
        try:
            _require_regular_file(fd, self.ledger_path)
            fcntl.flock(fd, fcntl.LOCK_SH)
            try:
                record = _tail_record(fd)
                if record is None:
                    return None
                try:
                    return _parse_record(record)
                except Exception as exc:
                    raise LedgerCorruptionError(
                        f"Malformed tail event record at line {_count_records_fd(fd)}: {exc}"
                    ) from exc
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    @property
    def head_hash(self) -> Optional[str]:
        """Event hash of the latest ledger record, or None if the ledger is empty."""
        latest = self.head()
        return latest.event_hash if latest else None

    @property
    def last_hash(self) -> Optional[str]:
        """Alias for head_hash."""
        return self.head_hash

    @property
    def current_sequence(self) -> int:
        """Sequence index of the latest ledger record, or 0 if empty."""
        latest = self.head()
        return latest.sequence if latest else 0

    def __len__(self) -> int:
        return self.current_sequence

    def get_event(self, sequence: int) -> Optional[AuditEvent]:
        if isinstance(sequence, bool) or not isinstance(sequence, int):
            raise TypeError("sequence must be an int")
        for event in self.iter_events():
            if event.sequence == sequence:
                return event
        return None

    def _iter_records(self) -> Iterator[AuditEvent]:
        """Yield every record in file order, one at a time, from a snapshot of the file.

        The shared lock is held only while the snapshot is taken (see ``_snapshot_lines``), never
        between yields: a suspended iterator does not block writers, and ``append()`` inside the
        loop does not deadlock. Records appended after the snapshot are not yielded.

        A non-blank line that does not parse raises ``LedgerCorruptionError`` whose
        ``position`` is the count of non-blank lines up to and including it: the chain
        position the record should occupy, never a value read from the record."""
        _model("AuditEvent")   # as in head(): outside the handler that reports a malformed record
        with contextlib.closing(_snapshot_lines(self.ledger_path)) as lines:
            position = 0
            for line_no, line in enumerate(lines, start=1):
                line = line.strip(_RECORD_PADDING)
                if not line:
                    continue
                position += 1
                try:
                    event = _parse_record(line)
                except Exception as exc:
                    err = LedgerCorruptionError(
                        f"Malformed event record at line {line_no}: {exc}"
                    )
                    err.position = position  # type: ignore[attr-defined]
                    raise err from exc
                yield event

    def _iter_lines(self) -> Iterator[Union[str, bytes]]:
        """Yield every non-blank line in file order from a snapshot of the file, without parsing it;
        no lock is held between yields. The native verifier parses fail-closed, so a torn line fails
        at its chain position. A line that is not UTF-8 is passed on as bytes and fails there too."""
        with contextlib.closing(_snapshot_lines(self.ledger_path)) as lines:
            for line in lines:
                line = line.strip(_RECORD_PADDING)
                if line:
                    try:
                        yield line.decode("utf-8")
                    except UnicodeDecodeError:
                        yield line

    def _verify_chain_native(
        self,
        anchor: Optional[ChainAnchor],
        legacy_timestamps_before: Optional[int],
        now_ts: str,
    ) -> ChainVerificationReport:
        """verify_chain through the Rust ChainVerifier; same report shape and warning contract."""
        ChainVerificationReport = _model("ChainVerificationReport")

        # The extension takes u64 arguments. No chain reaches a position past 2**64 - 1, so a larger
        # cutoff means the same as the largest one, and a larger anchor is one the chain cannot contain:
        # the same answers the Python loop gives, instead of an OverflowError.
        anchor_out_of_range = anchor is not None and anchor.sequence > _U64_MAX
        if legacy_timestamps_before is not None:
            legacy_timestamps_before = min(legacy_timestamps_before, _U64_MAX)
        out = _native.verify_lines(
            self._iter_lines(),
            anchor=(anchor.sequence, anchor.event_hash) if anchor is not None and not anchor_out_of_range else None,
            verifying_key=(
                self._ecdsa_p384_public_key if self._scheme == ECDSA_P384_SCHEME else self._ed25519_public_key
            ),
            legacy_timestamps_before=legacy_timestamps_before,
            scheme=ECDSA_P384_SCHEME if self._scheme == ECDSA_P384_SCHEME else "ed25519",
        )
        if anchor is not None and anchor_out_of_range and out["valid"]:
            out = dict(out)
            out["valid"] = False
            out["first_broken_sequence"] = anchor.sequence
            out["error_detail"] = f"Chain does not contain anchored event {anchor.sequence}"
            out["failure_kind"] = "anchor"
        detail = out["error_detail"]
        if out["failure_kind"] == "parse":
            # Same wording as the Python loop's LedgerCorruptionError path.
            detail = f"Malformed or partial event record at sequence {out['first_broken_sequence']}: {detail}"
        for text in out["warnings"]:
            warnings.warn(text, UserWarning, stacklevel=3)
        return ChainVerificationReport(
            valid=out["valid"],
            total_events=out["total_events"],
            root_hash=out["root_hash"],
            head_hash=out["head_hash"],
            first_broken_sequence=out["first_broken_sequence"],
            error_detail=detail,
            checked_at=now_ts,
            legacy_events=out["legacy_events"],
            legacy_timestamp_regressions=out["legacy_timestamp_regressions"],
            warnings=list(out["warnings"]),
            anchored=anchor is not None,
            verifier="native",
        )

    def iter_events(self, start: int = 1, end: Optional[int] = None) -> Iterator[AuditEvent]:
        if isinstance(start, bool) or not isinstance(start, int):
            raise TypeError("start must be an int")
        if end is not None and (isinstance(end, bool) or not isinstance(end, int)):
            raise TypeError("end must be an int or None")
        return self._iter_range(start, end)

    def _iter_range(self, start: int, end: Optional[int]) -> Iterator[AuditEvent]:
        for event in self._iter_records():
            if event.sequence < start:
                continue
            if end is not None and event.sequence > end:
                break
            yield event

    def _signature_valid(self, event: AuditEvent) -> bool:
        if self._ecdsa_p384_public_key is not None:
            return verify_signature_ecdsa_p384(event, self._ecdsa_p384_public_key)
        if self._ed25519_public_key is not None:
            return verify_signature_ed25519(event, self._ed25519_public_key)
        assert self._key is not None
        return verify_signature(event, self._key, scheme="hmac")

    def _signature_error(self, event: AuditEvent, position: int) -> str:
        signature = event.signature if isinstance(event.signature, str) else ""
        if self._scheme != "ed25519" and signature.startswith("ed25519:"):
            checks = "HMAC" if self._scheme == "hmac" else self._scheme
            return (f"Ed25519 signature at sequence {position}, but this ledger checks {checks} signatures; "
                    "open it with verify_key=<Ed25519 public key> to check Ed25519 signatures")
        if self._scheme != ECDSA_P384_SCHEME and signature.startswith(ECDSA_P384_SCHEME + ":"):
            checks = "HMAC" if self._scheme == "hmac" else "Ed25519"
            return (f"ECDSA P-384 signature at sequence {position}, but this ledger checks {checks} "
                    "signatures; open it with verify_key=<P-384 public key> and "
                    "signature_scheme='ecdsa-p384-sha384' to check it")
        return f"Missing or invalid signature at sequence {position}"

    def verify_chain(
        self,
        anchor: Optional[ChainAnchor] = None,
        legacy_timestamps_before: Optional[int] = None,
    ) -> ChainVerificationReport:
        """Verify sequence numbers, hash links, event hashes, timestamp order and, with a key,
        signatures, in one pass over the file with one record resident at a time.

        Without ``anchor`` this proves internal consistency only: an empty, truncated or fully
        recomputed chain passes, and only a key stops someone who can write the file from
        recomputing it. ``anchor`` (``AuditEvent.anchor()`` kept where the writer cannot change it)
        also detects rollback, truncation below the anchor and rewritten history up to it.
        ``first_broken_sequence`` is the chain position, never a value read from the record.
        On failure ``total_events`` is the number of records read up to and including the
        broken one; the rest of the file is not read.

        ``legacy_timestamps_before`` is the accept-as-historic cutoff (issue #14). Ledgers written
        before the strictly-increasing timestamp rule can hold records whose timestamp is not after
        their predecessor's (a host clock stepping backwards). With this set to a sequence ``>= 1``,
        such a regression at a sequence below the cutoff is counted in
        ``report.legacy_timestamp_regressions`` and reported once as a ``UserWarning`` and in
        ``report.warnings`` instead of failing the chain. Hashes, ``prev_hash`` links, sequence
        continuity, malformed timestamps and malformed lines stay strict everywhere, and the strict
        timestamp rule applies from the cutoff onwards. The Rust library and ``argus-verify
        --legacy-timestamps-before`` apply the same rule."""
        if legacy_timestamps_before is not None:
            # Sequence numbers start at 1, so 0 (or a bool, which int accepts) is a caller mistake;
            # refuse it rather than silently behaving as if the option were unset.
            if isinstance(legacy_timestamps_before, bool) or not isinstance(legacy_timestamps_before, int):
                raise TypeError("legacy_timestamps_before must be an int >= 1 or None")
            if legacy_timestamps_before < 1:
                raise ValueError("legacy_timestamps_before must be >= 1")
        ChainVerificationReport = _model("ChainVerificationReport")

        now_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        anchored = anchor is not None

        # A file that is not there is not an intact empty ledger: it may have been deleted, or its
        # volume may not be mounted. Nothing is created here; the first append() creates the file.
        # Nor is a symlink, directory, FIFO or device at the path: none of them holds a ledger.
        path_error = None
        try:
            path_mode: Optional[int] = os.lstat(self.ledger_path).st_mode
        except (FileNotFoundError, NotADirectoryError):
            path_mode = None
        except OSError as exc:
            path_mode, path_error = None, exc
        if path_mode is None or not stat.S_ISREG(path_mode):
            if path_error is not None:
                detail = f"Ledger file {self.ledger_path} cannot be examined: {path_error}"
            elif path_mode is None:
                detail = f"Ledger file {self.ledger_path} does not exist"
            elif stat.S_ISLNK(path_mode):
                detail = f"Ledger path {self.ledger_path} is a symbolic link"
            else:
                detail = f"Ledger path {self.ledger_path} is not a regular file"
            return ChainVerificationReport(
                valid=False,
                total_events=0,
                root_hash="",
                head_hash="",
                error_detail=detail,
                checked_at=now_ts,
                anchored=anchored,
            )

        # One verifier in two languages (issue #15): with the argus_ledger_native extension
        # present, the Rust ChainVerifier produces the verdict. HMAC-signed ledgers stay here
        # because the Rust crate has no HMAC scheme; ARGUS_LEDGER_PURE_PYTHON=1 opts out.
        hmac_signed = self._scheme == "hmac"
        # An extension from before ECDSA P-384 cannot check that scheme; the Python loop can.
        scheme_ok = self._scheme != ECDSA_P384_SCHEME or _native.supports_scheme(ECDSA_P384_SCHEME)
        # A ledger that requires FIPS uses the extension only if the extension itself runs in the
        # FIPS provider; a default build computes SHA-256 and Ed25519 in Rust, outside any provider.
        native_ok = _native.enabled() and (not self._require_fips or _fips.native_allowed())
        if native_ok and scheme_ok and not hmac_signed:
            try:
                return self._verify_chain_native(anchor, legacy_timestamps_before, now_ts)
            except LedgerCorruptionError as exc:
                return ChainVerificationReport(
                    valid=False,
                    total_events=0,
                    root_hash="",
                    head_hash="",
                    error_detail=str(exc),
                    checked_at=now_ts,
                    anchored=anchored,
                    verifier="native",
                )

        # Running state: a 50k-record ledger must not cost 50k resident models (F3).
        position = 0
        root_hash = ""
        head_hash = ""
        legacy_events = 0
        legacy_timestamp_regressions = 0
        first_legacy_regression: Optional[int] = None
        expected_prev = GENESIS_PREV_HASH
        prev_instant: Optional[int] = None
        anchor_matched = False

        def warning_lines(stacklevel: int) -> list:
            # One warning for the whole pass, not one per record: a historic ledger can hold
            # dozens, and the count plus the first position is what decides whether the cutoff
            # is right. Emitted when the report is built so it also fires on a later failure;
            # ``stacklevel`` points the warning at verify_chain's caller from either path.
            if first_legacy_regression is None:
                return []
            text = (
                f"{legacy_timestamp_regressions} timestamp regression(s) accepted as historic below "
                f"sequence {legacy_timestamps_before} (first at sequence {first_legacy_regression})"
            )
            warnings.warn(text, UserWarning, stacklevel=stacklevel)
            return [text]

        def broken(at: int, detail: str) -> ChainVerificationReport:
            return ChainVerificationReport(
                valid=False,
                total_events=position,
                root_hash=root_hash,
                head_hash=head_hash,
                first_broken_sequence=at,
                error_detail=detail,
                checked_at=now_ts,
                legacy_events=legacy_events,
                legacy_timestamp_regressions=legacy_timestamp_regressions,
                warnings=warning_lines(stacklevel=4),
                anchored=anchored,
            )

        records = self._iter_records()
        while True:
            try:
                event = next(records)
            except StopIteration:
                break
            except LedgerCorruptionError as exc:
                position = getattr(exc, "position", position + 1)
                return broken(position, f"Malformed or partial event record at sequence {position}: {exc}")
            position += 1
            idx = position

            if event.sequence != idx:
                return broken(idx, f"Sequence discontinuity: expected {idx}, found {event.sequence}")

            if event.prev_hash != expected_prev:
                return broken(
                    idx, f"Broken prev_hash at sequence {idx}: expected {expected_prev}, got {event.prev_hash}"
                )

            # Format-1 records may follow format-2 ones while a process still runs the previous release.
            # Relabelling a record's format cannot make it verify: its stored hash commits to one format.
            if not verify_event(event):
                return broken(idx, f"Tampered payload or signature at sequence {idx}")

            # Timestamp contract (shared with the Rust crate and argus-verify): strictly
            # increasing as instants, so a replayed or back-dated record cannot be spliced in.
            # A timestamp that does not parse always fails. One that is not strictly after its
            # predecessor fails unless the record lies below the accept-as-historic cutoff
            # (issue #14), in which case it is counted and reported once.
            instant = timestamp_nanos(event.timestamp)
            if instant is None:
                return broken(idx, f"Timestamp at sequence {idx} is malformed or not increasing")
            if prev_instant is not None and instant <= prev_instant:
                historic = legacy_timestamps_before is not None and idx < legacy_timestamps_before
                if not historic:
                    return broken(idx, f"Timestamp at sequence {idx} is malformed or not increasing")
                legacy_timestamp_regressions += 1
                if first_legacy_regression is None:
                    first_legacy_regression = idx

            if self._signed and not self._signature_valid(event):
                return broken(idx, self._signature_error(event, idx))

            if anchor is not None and anchor.sequence == idx:
                if event.event_hash != anchor.event_hash:
                    return broken(idx, f"Chain does not contain anchored event {idx}")
                anchor_matched = True

            legacy_events += event.hash_version == 1
            expected_prev = event.event_hash
            prev_instant = instant
            if idx == 1:
                root_hash = event.event_hash
            head_hash = event.event_hash

        if anchor is not None and not anchor_matched:
            # The anchor lies beyond the head: the file was truncated or rolled back.
            return broken(anchor.sequence, f"Chain does not contain anchored event {anchor.sequence}")

        return ChainVerificationReport(
            valid=True,
            total_events=position,
            root_hash=root_hash,
            head_hash=head_hash,
            checked_at=now_ts,
            legacy_events=legacy_events,
            legacy_timestamp_regressions=legacy_timestamp_regressions,
            warnings=warning_lines(stacklevel=3),
            anchored=anchored,
        )
