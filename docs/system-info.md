# `system.info` and the `run` pipeline

This document describes the standalone v0.1 execution path:
`sealrun run <command-id>` with `system.info`, the only command in this
build. There is no audit log yet (it is a separate, later piece of
work): in this build every refusal reason is carried by `error.code` in
the result envelope below. There is no server, transport or second
command.

## Pipeline order

Stages run in exactly this order; the first failing stage decides the
outcome and no later stage runs. In particular the command executes
only after every check has passed, and catalogue acceptance precedes
policy.

| # | Stage | Failure `error.code` | Status / exit |
|---|---|---|---|
| 0 | Generate `job_id`, take `started_at` | `execution_failed` (random failure) | failed / 1 |
| 1 | Ensure state dir exists (`MkdirAll`, `0700`); load trust store | `catalogue_state_invalid` (state dir unusable); `trust_store_invalid` (malformed trust file) | rejected / 3 |
| 2 | Verify + accept catalogue (signature, format, anti-rollback; persist state on acceptance) | `catalogue_missing`, `catalogue_invalid`, `trust_store_invalid`, `catalogue_state_invalid`, `catalogue_signature_invalid`, `catalogue_unknown_key`, `catalogue_rollback` | rejected / 3 |
| 3 | Command declared in verified catalogue? | `command_not_in_catalogue` | rejected / 3 |
| 4 | Command implemented in binary (registry lookup)? | `command_not_implemented` | rejected / 3 |
| 5 | Platform: catalogue `platforms` contains the host GOOS and GOOS is `windows` or `linux`? | `platform_not_supported` | rejected / 3 |
| 6 | Load policy; authorise catalogue command | `policy_missing`, `policy_invalid`, `policy_command_not_allowed`, `policy_sensitive_not_authorised` | rejected / 3 |
| 7 | Validate params against catalogue parameter schema | `parameters_invalid` | rejected / 3 |
| 8 | Acquire concurrency slot within effective timeout | wait exceeds timeout → `execution_timeout` | timeout / 1 |
| 9 | Execute with effective-timeout context | command error → `execution_failed` (or its preserved `rejection` code); deadline → `execution_timeout` | failed or timeout / 1 |
| 10 | Marshal `data`; enforce output cap | too large → `output_too_large`; marshal error / nil data → `execution_failed` | failed / 1 |
| — | All stages pass | — | success / 0 |

Ordering semantics worth knowing:

- **Not in catalogue vs not implemented are distinct** (ADR 0001). The
  catalogue must declare the command *and* the binary must implement it;
  the implementation check (stage 4) precedes the platform check
  (stage 5), so a declared-but-unimplemented command for another
  platform is `command_not_implemented`, not `platform_not_supported`.
- **Trust/catalogue ordering**: a missing or empty trust directory is
  not by itself an immediate rejection at stage 1 (only a malformed
  trust file is); stage 2 reads the catalogue first, so catalogue
  absent + trust absent is `catalogue_missing`, and catalogue present +
  trust absent is `catalogue_unknown_key`.
- **State advances on catalogue acceptance** (stage 2), even if policy
  or parameters later refuse the command. Accepting v2, being refused
  by policy, then presenting v1 is therefore a `catalogue_rollback`.
- **Policy before parameters**: a forbidden command with bad parameters
  yields the policy code; parameters are never validated and nothing
  executes.
- **Any parameter for `system.info` is refused**: its catalogue schema
  is empty properties, `required: []`, `additional_properties: false`,
  so `{"x":1}`, `[]`, `"x"` and malformed JSON are all
  `parameters_invalid` (exit 3, no execution). `--params {}`, an
  absent `--params`, and whitespace around `{}` are the only accepted
  forms. `system.info` also refuses non-`{}` parameters itself as
  defence in depth.
- A command-returned `rejection` error keeps its code:
  `parameters_invalid` becomes rejected/3; `execution_failed` and any
  other pinned code become failed/1. A non-`rejection` error becomes
  `execution_failed` with the fixed message — raw error text never
  reaches the envelope. If the context deadline expired, the timeout
  wins over any error returned while unwinding.

Fixed envelope messages (exact; they never interpolate user data, so no
paths, parameter values or command IDs leak):

| Code | Message |
|---|---|
| `catalogue_missing` | catalogue file is missing |
| `catalogue_invalid` | catalogue is invalid |
| `trust_store_invalid` | trusted key store is invalid |
| `catalogue_state_invalid` | catalogue anti-rollback state is invalid |
| `catalogue_signature_invalid` | catalogue signature is invalid |
| `catalogue_unknown_key` | catalogue signer is not trusted |
| `catalogue_rollback` | catalogue version is a rollback |
| `command_not_in_catalogue` | command is not declared in the catalogue |
| `command_not_implemented` | command is not implemented in this agent |
| `platform_not_supported` | command is not supported on this platform |
| `policy_missing` | local policy file is missing |
| `policy_invalid` | local policy is invalid |
| `policy_command_not_allowed` | command is not allowed by local policy |
| `policy_sensitive_not_authorised` | sensitive command refused by local policy |
| `parameters_invalid` | parameters do not match the declared schema |
| `execution_failed` | command execution failed |
| `execution_timeout` | command execution timed out |
| `output_too_large` | command output exceeds the local policy limit |

`audit_unavailable` exists in the code list but is never emitted in this
build; it arrives with the audit log.

Exit codes (complete list): `0` help/version or `run` success, `1`
execution failure or timeout (or internal error), `2` usage error
(stderr message plus usage text, no JSON), `3` trust/policy/parameter
rejection. For `run`, the process exit code always equals the envelope
`exit_code`; a rejected command is never 0 or 1, and a failed or
timed-out command is never 3.

## Result envelope

Every `run` outcome except a usage error prints exactly one JSON object
on stdout, newline-terminated, with nothing else on stdout and an empty
stderr. Field order is the order below.

| Field | Type | Definition |
|---|---|---|
| `job_id` | string | UUIDv4, lowercase hyphenated, from `crypto/rand`; generated once at pipeline entry before any state mutation. On random failure: the zero UUID, `failed`/1, `execution_failed`, `data: null`, and no state touched. |
| `status` | string | One of `success`, `failed`, `timeout`, `rejected`. (`pending`/`running`/`cancelled` are never emitted by the synchronous standalone runner.) |
| `exit_code` | integer | Per the exit-code table above. |
| `started_at` | string | RFC 3339 UTC, second precision, taken at pipeline entry. |
| `finished_at` | string | RFC 3339 UTC, second precision, when the outcome is decided; always `>= started_at` (clamped if the wall clock steps backwards). Present on rejections too. |
| `stdout` | string | Always `""` in v0.1 (native commands produce `data`, not text). |
| `stderr` | string | Always `""` in v0.1; error text never goes here. |
| `data` | object or null | The command's data object on success; JSON `null` on every rejection, failure and timeout. Never absent, never a string or array. |
| `agent_version` | string | `buildinfo.Version` verbatim (the same value `--version` prints, without commit/platform). |
| `error` | object, conditional | Present only when `status` is not `success`, as `{"code": "<reason code>", "message": "<fixed message>"}`; absent (not `null`) on success. |

There is deliberately no `command_id`, catalogue version or signer
field in the v0.1 envelope; the caller knows what it asked for.

## `system.info` data schema

On success `data` is exactly this object — no extra fields, no missing
fields, in this order:

| Field | Type | Linux source | Windows source | Failure behaviour |
|---|---|---|---|---|
| `hostname` | string | `os.Hostname()`, trimmed | `os.Hostname()`, trimmed | Failure or empty after trim fails the whole command (`execution_failed`, failed/1, `data: null`). |
| `os` | string | `runtime.GOOS` | `runtime.GOOS` | Cannot fail; only `linux`/`windows` succeed. |
| `os_version` | string | `PRETTY_NAME` from `/etc/os-release` (64 KiB cap), else `VERSION_ID`, else `""` | `"<major>.<minor>.<build>"` from `ntdll.dll!RtlGetVersion` | `""`, overall success. |
| `arch` | string | `runtime.GOARCH` (binary architecture) | `runtime.GOARCH` | Cannot fail. |
| `kernel_version` | string | Trimmed `/proc/sys/kernel/osrelease` (4 KiB cap) | Same `"<major>.<minor>.<build>"` string as `os_version` | `""`, overall success. |
| `agent_version` | string | `buildinfo.Version` verbatim | `buildinfo.Version` verbatim | Reported as-is. |
| `uptime_seconds` | integer ≥ 0 | First field of `/proc/uptime` (4 KiB cap), floored | `kernel32.dll!GetTickCount64()` ms / 1000 | `0`, overall success. Negative/NaN/Inf parsed values are failures. |
| `boot_time` | string | `btime` from `/proc/stat` (1 MiB cap) as Unix seconds, RFC 3339 UTC | `now − uptime`, truncated to the second (injected clock) | Zero time `"0001-01-01T00:00:00Z"`, overall success. A `btime` ≤ 0 is a failure; a future `btime` is reported as read. |

"Field failure" means the source is missing, unreadable, malformed,
oversized, invalid UTF-8, or contains control characters. Overall
success therefore requires only `hostname` + `os` + `arch`; every other
field degrades independently. Values are never invented (no
`"unknown"`, no edition names).

Parsing rules (Linux): os-release lines are `KEY=VALUE`, blank lines,
`#` comments and lines without `=` are ignored, keys are
case-sensitive, first occurrence wins, values may be unquoted,
single-quoted (literal) or double-quoted (only `\"`, `\\`, `\$`, `` \` ``
are unescaped; other backslash sequences are kept verbatim). There is
no `/etc/os-release` fallback to `/usr/lib/os-release` in v0.1, no
`uname`/`hostname` command, no D-Bus, no network and no environment
variables. Windows collection uses `syscall.NewLazyDLL` only for
`RtlGetVersion` and `GetTickCount64` — no x/sys, registry, WMI or
PowerShell — with `Find()` and NTSTATUS failures degrading as above.
Windows `os_version` and `kernel_version` are the same string in v0.1
(one triplet; no edition probing). `boot_time + uptime_seconds` need not
equal the current time (Linux `btime` is wall-clock while `/proc/uptime`
includes suspend time; Windows `boot_time` is derived), and tests never
assert that equality. The context is checked before collection and
between reads.

## Enforcement: timeout, output cap, semaphore

- **Effective timeout** is `min(catalogue max_timeout_seconds, policy
  max_timeout_seconds)`, obtained from the policy package — never
  recomputed in the runner. Policy `default_timeout_seconds` has no
  effect in v0.1. The timeout context is created at stage 8 (after all
  trust checks, so catalogue/policy I/O does not eat the budget) and
  covers semaphore wait + execution together; `started_at`/`finished_at`
  still span the whole pipeline. Execution runs in a goroutine with a
  buffered (capacity 1) result channel so the runner returns on
  deadline even if the command ignores its context (a command ignoring
  cancellation leaks its goroutine for the life of the process, which
  is acceptable in standalone mode; the slot is released because the job
  is over from the caller's perspective).
- **Output cap**: after successful execution the data object is
  marshalled; if it exceeds policy `max_output_bytes` the outcome is
  `failed`/1 `output_too_large` with `data: null` — oversized data is
  discarded, never truncated into invalid JSON. Exactly equal to the
  limit is allowed. The cap measures the serialised `data` object only
  — not the envelope, not `stdout`/`stderr` (always empty in v0.1).
- **Concurrency semaphore**: a counting semaphore sized lazily on the
  first authorised run to that run's policy `max_parallel_jobs`
  (1..16); later runs on the same runner reuse it even if their policy
  file changed the limit (**first limit wins** for the process
  lifetime). In standalone CLI use it never contends (one process, one
  run); it exists so the limit is enforced and unit-tested now. It does
  **not** bound parallelism across separate `sealrun` processes, and
  inter-process locking is out of scope for v0.1.

## Read-only, with one honest exception

`system.info` itself writes nothing, creates nothing, deletes nothing,
opens no network connection and starts no process (no shell, no
PowerShell, no subprocess of any kind; this is proven by an import test
over the whole `agent/` tree). The `run` pipeline as a whole has
exactly one write: the anti-rollback state file
(`catalogue-state.json`) under the state directory, persisted by the
catalogue accept step, plus creating the state directory itself if
absent. The catalogue, trust directory and policy are only read, and no
audit file exists yet. A runner test snapshots a temp tree before and
after a successful run and asserts the only difference is that state
file. Everything works for a non-privileged user; tests and the manual
recipe always pass explicit temp paths via flags.

## Standalone trust note

Whoever can write the trust directory and policy file and invoke the
binary locally is the local administrator (threat model §3 assumptions
and §4.5). The path flags do not weaken the future service-mode model,
because packaging (a later phase) fixes the paths and ACLs and the
service account owns them. Standalone mode applies the same trust rules
as remote mode — catalogue signature, anti-rollback, policy veto,
parameter schema — it is not a bypass; it only lets the local
administrator choose where the trust material lives.

## Manual positive-run recipe (summary)

CI deliberately has no positive smoke step: committing a signed
catalogue fixture or generating keys in shell steps would create a
trust-anchor lookalike. The positive path is proven by Go integration
tests that generate ephemeral Ed25519 keys in `t.TempDir()`, sign a
catalogue in-test, write a policy, and run the full pipeline on both CI
operating systems. To reproduce by hand, outside the repository:

1. Create a temp work dir (e.g. `/tmp/sealrun-manual/`) with `trust/` and
   `state/` subdirectories — never inside the repo.
2. Run a throwaway standard-library generator kept outside the repo. It
   generates an Ed25519 keypair in memory (the private key is **never
   written to disk**), writes `<workdir>/trust/<keyid>.pub` (keyid =
   lowercase hex SHA-256 of the raw public key; content = standard
   base64 of the raw key plus a newline), builds the catalogue payload
   (`{"format_version":1,"version":1,"issued_at":"<now RFC3339 UTC>","commands":[{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`),
   signs its DSSE PAE (`DSSEv1 <len(payloadType)> <payloadType>
   <len(payload)> <payload>`, payloadType
   `application/vnd.sealrun.catalogue.v1+json`), writes the DSSE
   envelope to `<workdir>/catalogue.json`, and writes the matching
   `policy.yaml` (`version: 1`, `mode: read-only`, `allowed_commands:
   [system.info]`, limits `max_parallel_jobs: 1`,
   `default_timeout_seconds: 30`, `max_timeout_seconds: 300`,
   `max_output_bytes: 1048576`).
3. Run the built binary with explicit flags pointing at the work dir;
   expect exit 0 and one JSON line with `status: "success"` and the
   eight pinned data fields. Pretty-print with `python3 -m json.tool`
   for eyeballing; the binary itself always emits one line.
4. Negative spot-checks (each exit 3, `data: null`, no execution):
   `--params '{"x":1}'` → `parameters_invalid`; a policy with
   `allowed_commands: []` → `policy_command_not_allowed`; one flipped
   base64 character in the catalogue payload →
   `catalogue_signature_invalid` or `catalogue_invalid`. Restore
   fixtures between checks (regenerate with a bumped catalogue version
   and remove `state/`, or anti-rollback correctly refuses a substituted
   catalogue).
5. Delete the whole work dir, generator included, and verify
   `git status` in the repo shows nothing from the recipe.
