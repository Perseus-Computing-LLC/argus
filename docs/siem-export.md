# SIEM export: RFC 5424 syslog, CEF and OCSF

`argus-export` reads an Argus ledger and emits one record per event in one of three formats:

| Format | What it is | Where it can go |
| --- | --- | --- |
| `syslog` | RFC 5424 message with Argus fields as structured data and the payload as MSG | file / stdout (one per line), UDP (RFC 5426), TCP with octet counting (RFC 6587), TLS with octet counting (RFC 5425) |
| `cef` | ArcSight Common Event Format version 0 | file / stdout (one per line) |
| `ocsf` | OCSF **1.3.0** event class **API Activity** (`class_uid` 6003) as JSON | file / stdout (JSON Lines) |

The network transports carry the `syslog` format only. To send CEF or OCSF, write a file or pipe
stdout into the collector's own shipper.

The exporter is Python standard library only (plus the package's existing dependencies) and lives in
`argus_ledger.siem`.

## Read-only guarantee

- Records are read with `AppendOnlyLedger.iter_events()`, the reader `argus-mcp` uses. It holds a
  **shared** lock only while it snapshots the file. The exporter never calls `append()`, never
  takes the exclusive lock, and never truncates, rewrites or creates a ledger file or directory. A
  missing ledger is an error (exit 2) and is not created.
- `--output` naming the ledger itself (including through a symlink) is refused.
- The test suite hashes the ledger's bytes and reads its size and `mtime` before and after every
  format, with and without `--verify`, and requires them to match (`tests/test_siem_cli.py`).
- The exporter leaves the ledger's mode as it is (from `0.1.0a16`; before that, opening the ledger
  cleared the group and other permission bits, which changed `ctime`). `argus-verify-py` and
  `argus-mcp` leave it alone too. A writer (`argus-hook`, `AppendOnlyLedger.append`) still makes the
  file owner-only, so a collector that reads through group permission needs the ledger copied or
  the export run by the owner.
- `--ledger PATH` (or `ARGUS_LEDGER_PATH`) is required. Unlike `argus-hook` and `argus-mcp`,
  the exporter has no built-in default path, so it never exports a ledger by accident.

## Usage

```sh
# RFC 5424 to stdout, one message per line
argus-export --ledger ~/.argus/audit.jsonl --format syslog

# Verify the chain first; export nothing (exit 1) if it is broken
argus-export --ledger audit.jsonl --format syslog --verify --output audit.syslog

# CEF and OCSF to files
argus-export --ledger audit.jsonl --format cef  --output audit.cef
argus-export --ledger audit.jsonl --format ocsf --output audit.ocsf.jsonl --hostname build-01.example.com

# Syslog to a collector: UDP, TCP (octet counting) or TLS (octet counting, CA you supply)
argus-export --ledger audit.jsonl --format syslog --transport udp --host 192.0.2.10 --port 514
argus-export --ledger audit.jsonl --format syslog --transport tcp --host 192.0.2.10 --port 601
argus-export --ledger audit.jsonl --format syslog --transport tls --host collector.example.com --port 6514 \
    --ca-file /etc/pki/collector-ca.pem [--server-name collector.example.com] [--client-cert c.pem --client-key c.key]

# A range, your enterprise number, the full signature text
argus-export --ledger audit.jsonl --format syslog --start 100 --end 200 \
    --enterprise-number 12345 --include-signature
```

`python -m argus_ledger.siem` is the same command. Options:

| Option | Meaning |
| --- | --- |
| `--ledger PATH` | ledger file (else `$ARGUS_LEDGER_PATH`; one is required) |
| `--format syslog\|cef\|ocsf` | output format (required) |
| `--output PATH\|-` | file to write (truncated if it exists) or `-` for stdout (default). File transport only |
| `--transport file\|udp\|tcp\|tls` | default `file`; network transports need `--host` and `--port` and the `syslog` format |
| `--timeout S` | socket timeout, default 10 s |
| `--ca-file`, `--server-name`, `--client-cert`, `--client-key` | TLS: CA bundle (required), the name the certificate must match (default `--host`), optional client certificate |
| `--verify` | run `verify_chain()` first and refuse to export if the chain is broken (see below) |
| `--include-signature` | include the full signature text; by default only the scheme name is exported |
| `--start N`, `--end N` | sequence range (inclusive) |
| `--hostname NAME` | syslog HOSTNAME and OCSF `src_endpoint` (default: the exporting host's name) |
| `--app-name`, `--procid` | syslog APP-NAME (default `argus`) and PROCID (default NILVALUE `-`) |
| `--facility N` | syslog facility 0-23, default 13 (log audit) |
| `--enterprise-number N`, `--sd-name NAME` | SD-ID is `NAME@N`, default `argus@32473` |
| `--no-bom` | omit the UTF-8 BOM before the syslog MSG |
| `--cef-payload-max N` | longest payload JSON in CEF `cs5`, default 4000 characters |

Exit status: `0` exported; `1` `--verify` found the chain broken (nothing exported) or the
ledger changed under a verified export; `2` usage error, missing ledger, I/O or transport error
(including a TLS certificate that does not verify), or a record that cannot be exported (an
unparseable timestamp). A one-line summary goes to stderr.

### `--verify`

`--verify` runs the existing `AppendOnlyLedger.verify_chain()`: sequence continuity, `prev_hash`
links, event hashes for both hash formats, and timestamp order. It does not check signatures,
because the exporter takes no key. Use `argus-verify --verifying-key` or a keyed `AppendOnlyLedger`
for that. The export is then limited to the verified records: records appended after the check
are left for the next run. If the record at the verified head no longer carries the verified hash
when the export reaches it, the export stops with exit 1. Records already sent stay sent; the
check bounds the export but does not make it atomic.

## Field mapping

| Argus field | RFC 5424 syslog | CEF | OCSF 1.3.0 API Activity |
| --- | --- | --- | --- |
| `sequence` | SD-PARAM `seq` | `cn1` (`cn1Label=sequence`) | `metadata.sequence`, `unmapped.sequence` |
| `event_id` | SD-PARAM `eventId` | `externalId` | `metadata.uid`, `unmapped.event_id` |
| `timestamp` | TIMESTAMP (UTC, `Z`, 6 fraction digits) | `rt` (epoch milliseconds) | `time` (epoch ms), `timezone_offset` (minutes, from the stored offset), `metadata.original_time` (as stored) |
| `event_type` | MSGID (sanitised, ≤ 32 chars), SD-PARAM `eventType` (exact) | Device Event Class ID and Name | `api.operation`, `activity_name` |
| `actor` | SD-PARAM `actor` | `suser` | `actor.user.name` |
| `payload` | MSG: BOM + compact canonical JSON | `cs5` (`cs5Label=payload`), compact canonical JSON, bounded | `unmapped.payload` (JSON object) |
| `event_hash` | SD-PARAM `eventHash` | `cs1` (`cs1Label=eventHash`) | `unmapped.event_hash` |
| `prev_hash` | SD-PARAM `prevHash` | `cs2` (`cs2Label=prevHash`) | `unmapped.prev_hash` |
| `hash_version` | SD-PARAM `hashVersion` (`1` or `2`) | `cs3` (`cs3Label=hashVersion`) | `unmapped.hash_version` |
| `signature`: scheme | SD-PARAM `sigScheme` | `cs4` (`cs4Label=signatureScheme`) | `unmapped.signature_scheme` |
| `signature`: text (`--include-signature` only) | SD-PARAM `signature` | `cs6` (`cs6Label=signature`) | `unmapped.signature` |
| severity (derived, below) | PRI severity | Severity | `severity_id`, `severity` |
| outcome (derived, below) | (none) | (none) | `status_id`, `status` |
| (exporter constants) | PRI facility, HOSTNAME, APP-NAME, PROCID, SD-ID | `CEF:0`, Device Vendor `Perseus Computing`, Device Product `Argus`, Device Version = `argus_ledger.__version__` | `metadata.version` `1.3.0`, `metadata.product` {`name` Argus, `vendor_name` Perseus Computing, `version`}, `metadata.log_provider` `argus-ledger`, `metadata.log_name` (ledger file name), `src_endpoint`, `class_uid` 6003, `category_uid` 6, `activity_id` 99, `type_uid` 600399, `message` |

The signature scheme is read from the stored text. It is `ed25519` for an `ed25519:` prefix,
`ecdsa-p384-sha384` for an `ecdsa-p384-sha384:` prefix, `hmac` for 64 lowercase hex characters,
`unknown` for any other text, and `none` when the record is unsigned. The exporter does not check
signatures, and by default it exports only the scheme name, not the signature bytes.

CEF puts the actor in `suser` (source user): the actor is the party that performed the action,
not its target.

## Severity mapping

Every record gets one of three levels. The checks run in order and the first match wins.

1. **error** if `event_type` contains `fail` or `error` (any case), or the payload's top-level
   `status` or `outcome` string is `error`, `failure`, `failed` or `fail`.
2. **warning** if `event_type` contains `deny`, `denied`, `refus` or `reject`, or `status`/`outcome`
   is `denied`, `deny`, `refused`, `rejected` or `blocked`.
3. **info** otherwise.

`argus-hook` writes `status` and `outcome` = `ok` or `error` into its tool-call records, and
`hook_input_refused` maps to warning.

| Level | syslog severity | CEF Severity (0-10) | OCSF `severity_id` |
| --- | --- | --- | --- |
| info | 6 Informational | 3 | 1 Informational |
| warning | 4 Warning | 6 | 2 Low |
| error | 3 Error | 8 | 3 Medium |

OCSF `status_id` is 2 Failure for warning and error records, 1 Success when `status`/`outcome` is
`ok`, `success` or `succeeded`, and 0 Unknown otherwise.

## RFC 5424 syslog

```
<110>1 2026-12-07T10:11:12.123456Z build-01 argus - tool.exec [argus@32473 seq="7" eventId="ev-0007" eventType="tool.exec" actor="agent-1" eventHash="bb…" prevHash="aa…" hashVersion="2" sigScheme="none"] BOM{"command":"build","n":3}
```

- **PRI** = facility × 8 + severity. The default facility is 13 (log audit, RFC 5424 Table 1), so
  info records are `<110>`. `--facility` takes 0-23.
- **TIMESTAMP**: the record's instant (either stored form: RFC 3339 with any offset, or decimal
  nanoseconds) converted to UTC, written as `YYYY-MM-DDTHH:MM:SS.ffffffZ`. The fraction is cut,
  not rounded, to the 6 digits RFC 5424 allows. A stored leap second (`:60`) becomes the next
  minute, because RFC 5424 forbids leap seconds. A timestamp that does not parse stops the export
  (exit 2) rather than being guessed.
- **HOSTNAME / APP-NAME / PROCID / MSGID**: PRINTUSASCII (33-126), at most 255 / 48 / 128 / 32
  characters. Any other character becomes `_`, longer values are cut, and an empty value is the
  NILVALUE `-`. MSGID is the event type, and the exact event type is also in `eventType`.
- **STRUCTURED-DATA**: one element with the private SD-ID `argus@32473`. **32473 is the IANA
  private enterprise number reserved for documentation (RFC 5612)**. A deployer should substitute
  their own PEN with `--enterprise-number` (and optionally `--sd-name`). Names are checked against
  the SD-NAME rule (1-32 printable ASCII, no `=`, space, `]` or `"`). PARAM-VALUEs escape `"`, `\`
  and `]` with a backslash (RFC 5424 §6.3.3) and are otherwise UTF-8 as stored.
- **MSG**: the UTF-8 BOM (RFC 5424 §6.4) followed by the payload as compact canonical JSON
  (sorted keys, no whitespace, non-ASCII kept as UTF-8). An empty payload is `{}`. `--no-bom`
  drops the BOM for receivers that mishandle it.
- **Line mode** (file/stdout): one message per line. JSON already escapes line breaks in the
  payload, so a raw CR or LF can only occur inside an SD-PARAM value. There they are written as
  the two characters `\r` / `\n`. This cannot be confused with stored text, because a stored
  backslash is always written as `\\`. Network transports send the message unchanged.

## CEF

```
CEF:0|Perseus Computing|Argus|0.1.0a14|tool.exec|tool.exec|3|rt=1796638272123 suser=agent-1 externalId=ev-0007 cs1Label=eventHash cs1=bb… cs2Label=prevHash cs2=aa… cs3Label=hashVersion cs3=2 cs4Label=signatureScheme cs4=none cs5Label=payload cs5={"command":"build","n":3} cn1Label=sequence cn1=7
```

- Header fields escape `\` as `\\` and `|` as `\|`; a CR or LF in a header field becomes a space.
- Extension values escape `\` as `\\`, `=` as `\=`, LF as `\n` and CR as `\r`. `|` is not
  escaped in the extension (CEF does not require it).
- The extension keys are fixed: `rt`, `suser`, `externalId`, `cs1`-`cs5` (+`cs6` with
  `--include-signature`) with their `csNLabel`, and `cn1`/`cn1Label`.
- `cs5` holds at most `--cef-payload-max` characters (default 4000) of payload JSON, counted
  before escaping. A longer payload is cut and ends with the marker `...[truncated]`, and the
  result including the marker is exactly the limit. The full payload is in the ledger, and the
  `event_hash` in `cs1` identifies the record it came from.

## OCSF

- **Pinned version:** OCSF **1.3.0**. **Class:** API Activity, `class_uid` 6003, category 6
  Application Activity. `activity_id` is 99 (Other), `activity_name` is the event type, and
  `type_uid` is `6003 * 100 + 99 = 600399`.
- **Why API Activity:** an Argus record is an agent's call into a tool or service. It has an
  acting identity (`actor`), an operation name (`event_type`), an outcome and the call's details
  (payload). API Activity's required attributes (`actor`, `api.operation`, `src_endpoint`)
  describe exactly that. Process Activity (1007) describes a process being launched, terminated
  or injected, which an Argus record does not record. Account Change (3001) and the other IAM
  classes describe identity changes. The API Activity ids Create/Read/Update/Delete cannot be
  derived from an Argus event type, so every record uses 99 Other and keeps the type in
  `activity_name`.
- **Required attributes emitted:** `activity_id`, `category_uid`, `class_uid`, `type_uid`,
  `time` (epoch ms), `severity_id`, `metadata` (`version`, `product.vendor_name`, plus `uid`,
  `product.name`/`version`, `log_provider`, `original_time`, `sequence`, `log_name`), `actor`
  (`user.name`), `api` (`operation`), `src_endpoint`. Recommended attributes emitted:
  `timezone_offset`, `status_id`, `status`, `message`. Argus-specific fields go in `unmapped`.
- **`src_endpoint`**: Argus records carry no source host, so this is `--hostname` (default: the
  exporting host's name). It goes in `src_endpoint.hostname` when it is a DNS-style name, and in
  `src_endpoint.name` otherwise. Pass the name of the host whose ledger you export.
- **Vendored requirements:** `src/argus_ledger/siem/ocsf_1_3_0_api_activity.json` is a minimal
  subset of the schema. It holds the attribute names, requirement levels, types, enum ids and
  `at_least_one` constraints for the class and for the objects the exporter emits (`metadata`,
  `product`, `actor`, `user`, `api`, `network_endpoint`, plus `service`, `request`). It was
  generated from **github.com/ocsf/ocsf-schema at tag `v1.3.0`**, files fetched from
  `https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.3.0/` on 2026-12-07: `version.json`,
  `dictionary.json`, `categories.json`, `events/base_event.json`,
  `includes/classification.json`, `includes/occurrence.json`,
  `events/application/application.json`, `events/application/api.json`, and
  `objects/{metadata,product,_entity,actor,user,api,network_endpoint,endpoint,service,request}.json`.
  Each source file's SHA-256 is recorded in the JSON. Optional profiles (cloud, datetime, osint,
  container, data_classification) are not merged. `load_vendored_spec()` returns it.
- **What is checked:** the test suite checks every emitted record, including every record of a
  mixed format-1/format-2 ledger, against the vendored OCSF 1.3.0 attribute requirements for
  class API Activity. The check covers required attributes, unknown attributes, types, enum ids,
  regexes, `at_least_one` constraints, `class_uid`/`category_uid`, and `type_uid` =
  `class_uid * 100 + activity_id` (`tests/test_siem_ocsf.py`). This is a check against that
  vendored subset. OCSF has not validated or certified these records.

## Transports and framing

| Transport | Framing | Notes |
| --- | --- | --- |
| `file` / stdout | one record per line, `\n`-terminated | syslog: line escaping as above; CEF: one line by construction; OCSF: compact JSON (JSON escapes line breaks) |
| `udp` | one message per datagram (RFC 5426) | a message over 65507 bytes is refused (exit 2), never cut; no delivery guarantee |
| `tcp` | octet counting `LEN SP MSG` (RFC 6587 §3.4.1) | no LF framing, so line breaks inside values pass through unchanged |
| `tls` | octet counting over TLS (RFC 5425) | TLS 1.2 minimum; the server certificate must chain to `--ca-file` and match `--server-name` (default `--host`); optional client certificate |

Every socket operation has a timeout (`--timeout`, default 10 s). Nothing is retried, queued or
spooled. A failed connection or send stops the export with exit 2, and records already sent stay
sent. Re-run with `--start` to resume.

## Hash formats 1 and 2

Both record formats are read and exported the same way, including in one ledger (a ledger written
before format 2, or during a rolling upgrade). Each exported record carries its own `hash_version`
(`1` = the legacy `:`-joined preimage, verify-only; `2` = the current length-prefixed format), so
a consumer can tell which events are bound under the weaker legacy hash. `--verify` checks both
formats as `verify_chain()` does. The tests export a ledger with two format-1 records (one
HMAC-signed, one unsigned) followed by format-2 records (unsigned, HMAC-signed and, where the
OpenSSL provider offers it, Ed25519-signed) in every format.

## Tested against

Only **local stand-in collectors** in the test suite (`tests/test_siem_transport.py`), all on
127.0.0.1 with ephemeral ports and bounded timeouts:

- a UDP receiver that collects one datagram per message;
- a TCP receiver that parses RFC 6587 octet-counting frames;
- a TLS receiver (TLS 1.2+) with a certificate from a throwaway CA that the test generates in its
  temporary directory with `cryptography`. Negative cases cover a CA that did not sign the server
  and a server-name mismatch.

Every received message is parsed back against a regular expression for the RFC 5424 ABNF. CEF
lines are parsed back with an independent reader (`tests/test_siem_cef.py`) and OCSF records are
checked against the vendored attribute requirements. **No customer SIEM or commercial collector
was used.** Acceptance by any particular SIEM, including its parsing of the `argus@PEN` structured
data, the BOM, CEF custom fields or OCSF `unmapped`, has not been tested.

## Limits

- CEF and OCSF are written to files or stdout only; only syslog has network transports.
- No retry, spooling, rate limiting or resume state; use `--start`/`--end` to export ranges.
- `--verify` checks hashes, links and timestamp order but not signatures.
- `--output` truncates an existing output file, and a failed export can leave a partial file.
