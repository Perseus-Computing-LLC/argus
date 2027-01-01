# Using Argus with Claude Code

Argus can keep a tamper-evident record of every tool call Claude Code makes, using the same event shape the
Hermes `argus-ledger` plugin writes. Two pieces do this:

- **`argus-hook`** runs from Claude Code's `PreToolUse`, `PostToolUse` and `PostToolUseFailure` hooks and
  appends one event per hook to a local Argus ledger.
- **`argus-mcp`** is a read-only stdio MCP server with two tools, `argus_verify` and `argus_tail`, so the
  model (or you, through the model) can check the chain and read recent events.

The flow is **authorize → execute → verify**: the pre hook records that a call is about to run, Claude Code runs
it, the post hook records what came of it, and `argus-verify` (or `argus_verify`) checks the whole chain.

There is deliberately **no append tool** in the MCP server. The model must not be able to write its own audit
record; events come only from the hooks, which Claude Code runs outside the model's control.

---

## What gets recorded

| Hook | Event type | Payload fields |
| --- | --- | --- |
| `PreToolUse` | `tool_authorization` | `tool`, `hook_event`, `arg_keys`, `args_digest`, `gateway_ref`, `session_ref`, `harness`, `harness_version` |
| `PostToolUse` | `tool_execution` | the above, plus `status` (`ok`), `outcome` (`ok`), `duration_ms`, `error_type` (`null`), `model_ref` |
| `PostToolUseFailure` | `tool_execution` | the above with `status`/`outcome` `error`, `error_type` (`tool_error` or `interrupt`) and, for a shell command, `exit_code` |

Every event's actor is `claude_code_hook` and `harness` is `claude-code`.

- **`arg_keys`** are the argument *names*, sorted. A name outside the identifier pattern
  `[A-Za-z_][A-Za-z0-9_]*` (64 characters at most) is stored as `[redacted]`, because the model chose it and it could hold a value.
- **`args_digest`** is HMAC-SHA256 over the canonical JSON of the arguments, truncated to 16 hex characters,
  under a key kept in `ARGUS_HOOK_KEY_FILE` (default `~/.config/argus/hook.key`). The key is created
  owner-only (0600) with 32 random bytes the first time a hook runs, and it never goes into the ledger or any
  output. With the key, two identical calls can be matched. Without it, the digest reveals nothing about the arguments.
- **`gateway_ref`** is a keyed digest of Claude Code's `tool_use_id`. The pre and post events of one call
  have the same value, so they can be paired even when other calls interleave.
- **`session_ref`** is a keyed HMAC-SHA256 prefix of the session id (16 hex characters, under the same hook key as `args_digest` and `gateway_ref`). Ledgers written before and after `session_ref` became keyed do not join on it.
- **`model_ref`** is always `unknown`: Claude Code does not pass the model name to tool hooks.
- **`harness_version`** is `unknown` unless you set `ARGUS_HARNESS_VERSION` (Claude Code does not pass its version to hooks either).

**Never recorded:** argument values, tool output, and error text. From a failed shell call, only the first line
`Exit code N` is read, as an integer. Input that is not a JSON object is recorded as a `hook_input_refused` event
holding only the parser's error class and the input length.

## Failure policy

A hook never blocks a session by default:

- If the full event cannot be built (unusual input), a smaller record is written instead, with
  `enrichment_refused` naming the error class.
- If the ledger cannot be written at all (disk full, permissions, a directory in the way), the hook prints one
  line starting with `argus-hook: event not recorded` on stderr and **exits 0**, so the tool call goes ahead.
  Claude Code shows hook stderr only in debug logging, so check the chain with `argus_verify` and compare the
  event count against your session.
- With **`--fail-closed`**, a `PreToolUse` event that cannot be recorded exits **2**, which makes Claude Code
  refuse the tool call. Use this where an unrecorded call must not run. Post events always exit 0: the tool has
  already run, so blocking at that point changes nothing.

Many hook processes can append to one ledger at the same time. They take the ledger's own file lock, so sequence
numbers stay continuous and timestamps strictly increase. The test suite runs 8 processes × 200 events against
one file and checks the result with `argus-verify` in strict mode.

## Cost per call

Each hook is a separate Python process, so what it costs is mostly what it imports. From `0.1.0a16` the hook
and the append path it uses import the standard library only: no pydantic, no `cryptography`.

Measured on the development host (CPython 3.12, installed with `uv pip install --compile-bytecode`, median of
31 runs of one `PreToolUse` event, including process start, the file lock and the fsync):

| | `0.1.0a15` | `0.1.0a16` |
| --- | --- | --- |
| `argus-hook`, start to exit | 96 ms | 28 ms |
| of which the interpreter starting with nothing imported | 9 ms | 8 ms |

Earlier versions of this page said about 340 ms. That figure was taken in a shell with
`PYTHONDONTWRITEBYTECODE=1`, where Python recompiles every module on every run; it overstated the cost by
about 3.5 times. If you see hundreds of milliseconds per call, check that variable and that the install
directory is writable or was installed with compiled bytecode.

The settings below run the pre hook synchronously, so the authorization record is written before the tool
starts. The two post hooks run with `"async": true`, so they never hold up the turn. If you do not need
`--fail-closed` you can make the pre hook async as well; `gateway_ref` still pairs the events.

---

## Step 1: Install

`argus-hook`, `argus-mcp` and `argus-verify-py` are console scripts of the `argus-ledger` Python package. The
first two ship from `0.1.0a12`, `argus-verify-py` and the faster hook from `0.1.0a16`:

```bash
uv tool install "argus-ledger==0.1.0a16"
# or: pipx install "argus-ledger==0.1.0a16"
command -v argus-hook argus-mcp argus-verify-py
```

Install it as a tool (`uv tool` or `pipx`) rather than through `uvx` in the hook command: `uvx` resolves the
environment on every call, which adds time to every tool call.

The hook runs with Claude Code's environment. A `PYTHONPATH` that points at another interpreter's packages
breaks the import, and the hook then fails before it can record anything. Claude Code treats that as a
non-blocking error, so the session carries on unrecorded. Keep `PYTHONPATH` unset for Claude Code, or set
`PYTHONPATH` to an empty value in the settings `env` block.

## Step 2: Configure the hooks

Add this to `~/.claude/settings.json` (all projects) or `.claude/settings.json` (one project). It contains
paths only, never the key:

```json
{
  "env": {
    "ARGUS_LEDGER_PATH": "/home/you/.local/state/argus/claude-code.jsonl",
    "ARGUS_HOOK_KEY_FILE": "/home/you/.config/argus/hook.key"
  },
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "argus-hook", "timeout": 10 } ] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "argus-hook", "timeout": 10, "async": true } ] }
    ],
    "PostToolUseFailure": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "argus-hook", "timeout": 10, "async": true } ] }
    ]
  }
}
```

- Without `ARGUS_LEDGER_PATH` the ledger is `$XDG_STATE_HOME/argus/claude-code.jsonl`
  (`~/.local/state/argus/claude-code.jsonl`). `--ledger PATH` and `--key-file PATH` on the command line override both variables.
- For a fail-closed pre hook, use `"command": "argus-hook --fail-closed"`.
- `"matcher": "*"` records every tool. Narrow it (for example `"Bash|Edit|Write|mcp__.*"`) to record fewer.
- The ledger file and its directory are created owner-only (0600 / 0700) on the first event.

## Step 3: Register the read-only MCP server

```bash
claude mcp add --transport stdio argus -- argus-mcp --ledger "$HOME/.local/state/argus/claude-code.jsonl"
```

or in a project `.mcp.json`:

```json
{
  "mcpServers": {
    "argus": {
      "command": "argus-mcp",
      "args": ["--ledger", "${HOME}/.local/state/argus/claude-code.jsonl"]
    }
  }
}
```

The server never creates a ledger. Pointed at a missing file, both tools return an error. Tools:

- **`argus_verify`**: whole-chain check (sequence continuity, `prev_hash` links, event hashes, strictly
  increasing timestamps). Optional `anchor_sequence` + `anchor_hash` checks the chain still contains an event
  you witnessed earlier (this catches truncation and rewritten history up to that point). Optional
  `legacy_timestamps_before` accepts timestamp regressions below that sequence, for ledgers written before the
  strict timestamp rule. On failure it reports `first_broken_sequence` and `error_detail`. Without an anchor the
  check proves internal consistency only: someone who can rewrite the whole file can recompute the chain, so keep
  an anchor (a recent `head_hash` and its sequence) somewhere the writer cannot change.
- **`argus_tail`**: the last `n` events (default 20, at most 200), labelled as data rather than instructions.

## Step 4: Check it

Start `claude` and ask it to run a shell command, then call `argus_verify` and `argus_tail` with `n=4`. You should
see a `tool_authorization` / `tool_execution` pair for each call with the same `gateway_ref`, and `valid: true`.
Outside Claude Code:

```bash
argus-verify-py                                          # Python, installed with argus-hook; default ledger
argus-verify ~/.local/state/argus/claude-code.jsonl     # Rust binary (cargo install argus-ledger), same verdict
```

`argus-verify-py` ships in the same package as the hook (from `0.1.0a16`), so nothing else has to be built or
downloaded. It exits 0 for a valid chain, 1 for an integrity violation and 2 for a usage or file error, as the
Rust binary does, and takes the same `--anchor <SEQ>:<HASH>`, `--anchor-file <PATH>` and
`--legacy-timestamps-before <SEQ>`. The exit code is the verdict even when the output cannot be written
(a closed or broken pipe, a full disk), and 1 is given only when the chain was read and found broken: anything
that stops the check before a verdict exits 2. `--json` prints one JSON object, but its keys are the Python
package's report, not the Rust binary's, so a script reads one or the other. It does not check signatures; the
hook writes none. It only reads: it creates nothing and leaves the ledger's mode as it is.

On success it prints the head of the chain and the file it checked:

```text
OK: 8 events, chain valid (verifier: native)
head: 8:5f0c...e1a2
anchors: none given; this shows internal consistency only
ledger: /home/you/.local/state/argus/claude-code.jsonl
```

The `head:` value is an anchor. Copy it somewhere the account running Claude Code cannot change, and pass it
back later:

```bash
argus-verify-py --anchor 8:5f0c...e1a2
```

A chain that was rewritten, rolled back or cut off below that point then fails with exit 1. Without an anchor,
a chain rebuilt from scratch by whoever can write the file passes: the hashes only prove the file agrees with
itself.

What one real session on the development host recorded (Claude Code 2.1.337; the Bash command was
`echo ... && ls /nonexistent-dir`, which fails):

| seq | event_type | tool | hook | status | exit_code |
| --- | --- | --- | --- | --- | --- |
| 1 | tool_authorization | Bash | PreToolUse | | |
| 2 | tool_execution | Bash | PostToolUseFailure | error | 2 |
| 3 | tool_authorization | ToolSearch | PreToolUse | | |
| 4 | tool_execution | ToolSearch | PostToolUse | ok | |
| 5 | tool_authorization | mcp__argus__argus_verify | PreToolUse | | |
| 6 | tool_execution | mcp__argus__argus_verify | PostToolUse | ok | |
| 7 | tool_authorization | mcp__argus__argus_tail | PreToolUse | | |
| 8 | tool_execution | mcp__argus__argus_tail | PostToolUse | ok | |

`argus-verify` accepted the 8-event chain, and neither the command text nor its output appeared in the file.

## Limits

- The ledger is only as trustworthy as the account that writes it: a process running as you can delete or
  rewrite the file. Anchors held elsewhere detect a rewrite. Nothing on the same machine prevents one.
- Events are not signed by the hook. `AppendOnlyLedger` supports HMAC and Ed25519 signing, and wiring a signing
  key into `argus-hook` is future work.
- Tool calls that Claude Code rejects before execution (unknown tool, invalid input) fire no hooks and leave no
  record. A permission denial fires `PreToolUse`, so it leaves a `tool_authorization` with no matching `tool_execution`.
