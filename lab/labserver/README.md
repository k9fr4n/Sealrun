# labserver — phase 4C lab server (test-only)

Standalone lab server for the phase 4C installed-system proofs
(issue #75): mTLS enrolment, heartbeat, signed catalogue and
job delivery, result/event/operation capture, plus revocation,
trust-anchor and update surfaces served as static files when
supplied. It adapts the e2e reference-server behaviour
(`e2e/refserver_test.go`) to labtool-generated roots. It is
never shipped and must never be trusted beyond the merged
verification pipeline: the agent verifies every message as it
would in production.

Every Go file in this directory carries the lab-tooling header:
test-only, never shipped in packages, never invoked by the
agent or helper at runtime.

## Jobs file format

Jobs are plain specs; the labserver signs each one at serve
time with the lab job-signing key, bound to the enrolled
machine. Restart the labserver to pick up a changed jobs file.

```json
[
  {"command_id": "system.info"},
  {"command_id": "service.status",
   "parameters": {"service_name": "fixture-svc"},
   "catalogue_version": 1,
   "expires_in_seconds": 3600}
]
```

Fields: `command_id` (required), `parameters` (raw JSON,
default `{}`), `job_id` (default: assigned at load),
`machine_id` (default: the enrolled machine; a spec naming a
different machine is not delivered to this one),
`catalogue_version` (default: the catalogue file's version),
`expires_in_seconds` (default 3600),
`operator_authorisation` (optional raw DSSE envelope carried
verbatim for sensitive jobs; produce one with
`labtool operator-auth`).

Two alternatives for sensitive/expiry scenarios:

- `"operator_auth_mint": true` (+ optional
  `"operator_auth_validity_seconds"`, default 600): the
  labserver mints a bound operator authorisation at serve
  time (machine/job/command/effective-params/catalogue) with
  the roots operator key. Use for `service.start/stop/restart`,
  `system.reboot`, `process.terminate`, `updates.install`
  specs in managed runs. The first-built envelope (including
  the minted authorisation) is **cached per (job, machine)
  and redelivered byte-identical on every poll until the
  result is captured** — re-minting per poll would change
  the `authorisation_id`/nonce and break the agent's
  authorisation binding on redelivery of a long operation
  (spurious `job_replay`).
- `"raw_envelope": "<pre-signed DSSE envelope JSON>"`:
  static-envelope mode. The envelope (build one with
  `labtool job-envelope`, backdate `--issued-at` for an
  expired job) is delivered **byte-identical on every poll,
  never re-signed**, until its result is captured. Identity
  (`job_id`/`machine_id`) is parsed from the payload at load.

A `{"jobs": [...]}` object wrapper is also accepted. A job is
served until its result is captured, then never again by this
server instance.

## Dedup, validation, result binding, capture failures

Verified against the agent's delivery decoders
(`agent/internal/checks/delivery.go`,
`agent/internal/operations/delivery.go`,
`agent/internal/results/transmitter.go`):

- **Events** (`POST /v1/events`, ≤50/batch, ≤256 KiB payload):
  elements must carry the exact 15-field agent `Event` set
  and pass the agent enum/range checks mirrored from
  `agent/internal/checks` (protocol/machine binding, UUIDv4
  event_id, check-id grammar, the nine check types, state/
  severity/summary-code closed sets, strict-second
  timestamps, `occurrence_count` 1..1000000, catalogue
  version ≥1, ≤8 integer metrics, null-or-hex64 target_id).
  Redelivery partitions `duplicate_event_ids` (dedup key
  machine+event_id); an invalid element with a recoverable
  event_id partitions `rejected` with
  `reason_code:"event_invalid"` (the only reason the agent
  ack accepts; rejected ids leave the agent queue) — never
  an accepted ack for a malformed element. Whole-batch
  malformed (bad signature, wrong machine, bad batch/sent_at,
  over-cap, element without a string event_id) answers
  HTTP 400 `event_invalid` with no ack body; the agent
  retains the whole batch and retries (non-200 is never
  delivery).
- **Operations** (`POST /v1/operations`, ≤20/batch,
  ≤256 KiB): elements must carry the exact 12-field agent
  `Update` set and pass the agent `validateUpdate` rules
  mirrored from `agent/internal/operations` (UUIDv4
  operation/job ids, command grammar, family/phase closed
  sets with the terminal-phase pairing, state enum,
  `percent` null-or-0..100, strict-second
  execute/updated timestamps, the
  cancellable-only-for-reboot-scheduled rule, and result
  null-vs-outcome-object pairing per terminality). Dedup
  key machine+operation_id+seq+payload-hash. Identical
  redelivery → `duplicate`; same key, different bytes →
  `rejected`/`sequence_conflict`; any other invalid element
  with a recoverable (operation_id, seq) →
  `rejected`/`invalid` (the closed ack reason set). An
  element without a partitionable identity (`seq < 1` or
  unparseable) cannot be ack-carried, so the whole batch
  answers HTTP 400 `job_invalid` and the agent retains it.
- **Results**: the labserver records issued job_ids per
  machine at delivery. A result POST for a never-issued
  job_id is refused `409` + `status:"duplicate"` with a
  zero hash and is **not** captured as stored (it is logged
  to `results.jsonl` as `never_issued_refused`); the agent
  transmitter reads 409+duplicate with a non-matching hash
  as its pinned terminal conflict outcome, so the queue
  does not deadlock. Issued results store (`200 stored`),
  redeliveries answer `409` duplicate with the stored hash.
  Stored results are keyed machine+job_id: the same job_id
  delivered to two machines stores (and completes) per
  machine, never cross-starving.
- **Capture failures**: capture is ack-ordered. If writing
  to the out dir fails, the handler logs loudly, counts the
  failure, answers HTTP 500 (retryable for every agent
  channel) and commits nothing — never a `stored`/
  `accepted` ack for uncaptured bytes. Enrol/heartbeat
  capture is a side channel: failures log loudly but the
  protocol exchange continues.

## Hostile modes (`-hostile a,b` — lab negatives)

| Mode | Behaviour | Expected agent refusal |
|---|---|---|
| `catalogue-widen` | Serves a catalogue (version+1) whose first command declares one past its compiled timeout cap, signed by the catalogue root | Catalogue sync refuses `catalogue_invalid`; nothing executes |
| `wrong-root-update` | Re-signs the `-update-manifest` payload with the **job-signing** key | Update discovery refuses `update_invalid` (signer is not a provisioned update anchor) |
| `replay-job` | Delivers every job envelope twice, byte-identical, in one poll | First copy executes (or reaches its gate); second copy refuses `job_replay`, audited, no second result stored |
| `forged-operator-auth` | Minted authorisations (`operator_auth_mint` specs) are signed by an ephemeral attacker key instead of the operator root | `operator_authorisation_unknown_key` at the managed job gate; no dispatch |
| _(no flag: expiry negative)_ | A `raw_envelope` spec backdated so the pre-signed envelope is already expired, redelivered byte-identical on every poll (replay-of-expired) | `job_expired` at the job gate on every delivery; never re-signed back to validity, no result stored |

Unknown modes are a usage error. `wrong-root-update` needs
`-update-manifest`; `forged-operator-auth` needs minting
specs. Start the hostile server against fresh agent state
(same-version catalogue anti-rollback otherwise masks the
widened-catalogue refusal).

## Operator-auth smoke (host, managed serve)

Proves a minted authorisation's binding is accepted by the
real pipeline without an installed helper: with no helper
reachable, a correctly bound `service.restart` job passes
the operator-authorisation gate and terminates at the
helper dispatch as `helper_unavailable` — crucially **not**
any `operator_authorisation_*` code. (Run-mode `sealrun run`
cannot prove this: it refuses sensitive commands at the
policy gate before any authorisation concept exists.)

```bash
# The provisioned policy must list the fixture service in
# sensitive_services, or the managed pipeline refuses
# policy_sensitive_not_authorised before the authorisation gate:
$S/labtool policy --kind optin --services SealrunLabSvc \
  --out $S/agent/config/policy.yaml
# jobs file with a minted sensitive job (machine bound at serve time):
printf '[{"command_id":"service.restart","parameters":{"service_name":"SealrunLabSvc"},"operator_auth_mint":true}]\n' > $S/jobs.json
$S/labserver -listen 127.0.0.1:8911 -roots $S/roots \
  -jobs $S/jobs.json -out $S/out -enrol-token-out $S/token.txt &
# enrol + serve per the spike steps below, then read $S/out/results.jsonl:
# the service.restart result carries helper_unavailable and no
# operator_authorisation code. With -hostile=forged-operator-auth
# the same run must instead carry operator_authorisation_unknown_key.
```

## Manual spike steps (verified 2027-01-02, Linux arm64 host)

Prerequisites: `go` toolchain, this worktree built. Everything
below runs on loopback with throwaway lab keys under a temp
directory; no key material touches the repository.

```bash
S=/tmp/lab75-spike                      # any scratch dir
mkdir -p $S
cd /path/to/Sealrun-75                  # this worktree
CGO_ENABLED=0 go build -o $S/sealrun ./agent/cmd/sealrun
go build -o $S/labtool ./lab/labtool/cmd/labtool
go build -o $S/labserver ./lab/labserver

# 1. Fresh lab roots: keys/, catalogue.json, both policies,
#    revocations.json, trust/, anchor stores, server cert.
$S/labtool init --out $S/roots

# 2. One read-only job spec.
printf '[{"command_id":"system.info"}]\n' > $S/jobs.json

# 3. Agent config layout (mirrors the e2e p2Agent fixture):
#    <config>/config.yaml, policy.yaml, trust/<keyid>.pub,
#    operator-trust.json, update-trust.json; enrolment and
#    state land under <state>/.
mkdir -p $S/agent/config/trust $S/agent/state $S/out
cp $S/roots/trust/*.pub $S/agent/config/trust/
cp $S/roots/policy-default.yaml $S/agent/config/policy.yaml
cp $S/roots/operator-trust.json $S/roots/update-trust.json $S/agent/config/
```

`config.yaml` (the `ca_fingerprint` is
`roots.json` → `enrol_ca_fingerprint`, the SHA-256 hex of the
enrolment CA certificate):

```yaml
version: 1
server:
  url: "https://127.0.0.1:8911"
  ca_fingerprint: "<fingerprint>"
polling:
  heartbeat_interval_seconds: 10
  job_poll_interval_seconds: 5
  catalogue_sync_interval_seconds: 60
  request_timeout_seconds: 5
  backoff_initial_seconds: 5
  backoff_max_seconds: 5
paths:
  state_dir: "<agent state dir>"
```

```bash
# 4. Start the labserver. The enrolment token is generated
#    into -enrol-token-out (mode 0600, exclusive create); the
#    server logs only its SHA-256 fingerprint, never the value.
#    (Or pre-write a token file 0600 and pass -enrol-token-file.)
$S/labserver -listen 127.0.0.1:8911 -roots $S/roots \
  -jobs $S/jobs.json -out $S/out -enrol-token-out $S/token.txt &

# 5. Enrol (token file mode 0600, written by the server above).
$S/sealrun enrol --token-file $S/token.txt \
  --config $S/agent/config/config.yaml --state-dir $S/agent/state
# -> {"status":"enrolled", ...} exit 0

# 6. Serve briefly (stdout stays empty; lifecycle on stderr).
$S/sealrun serve --config $S/agent/config/config.yaml &
```

Expected within ~10 s: `serve` stderr shows the catalogue and
all five revocation roles accepted; `$S/out/results.jsonl`
gains one line with `"status":"success"`, `"command_id":
"system.info"` and `ack_status:"stored"`;
`$S/out/heartbeats.jsonl` shows the 28 announced capabilities
(20 `command.*.v1` plus platform/arch/heartbeat/renewal/
revocation/signed-update/trust-rotation/operator-authorisation).
Stop both processes (SIGINT for `serve`).

Notes from the verified run:

- The very first job poll can log `job ... rejected
  (catalogue_missing)` before the first catalogue sync lands;
  the same job is then delivered again and executes. This is
  the merged serve pipeline's normal startup ordering, not a
  labserver defect.
- The enrolment registry and token are in-memory: restarting
  the labserver forgets enrolled machines. After a labserver
  restart, wipe the agent state directory and enrol afresh
  (a bare `--force-reenrol` reuses the machine identity but
  the previously issued client certificate stays the one on
  file under `identity/`, which the restarted labserver does
  not know).
- `-events-optin` / `-operations-optin` add `events_v1` /
  `operations_v1` to heartbeat responses; the agent then
  delivers signed batches to `POST /v1/events` /
  `POST /v1/operations`, captured to `events.jsonl` /
  `operations.jsonl` with full-partition acknowledgements.
- `-revocations` defaults to `<roots>/revocations.json`;
  `-trust-anchors` and `-update-manifest` take static files;
  `-update-dir` serves artefact files under `/v1/update/<name>`
  (backslash and traversal refused; the resolved path must stay
  inside the update dir and symlinked artefact files are
  refused). Absent surfaces answer 404, which the agent loops
  treat as courier absence.
- Restarting the labserver forgets the enrolment registry,
  issued-job and dedup state (all in-memory).

## Windows host recipe (cross-compile + run on 203-class hosts)

From a Linux/Windows build host the whole lab set
cross-compiles with the stdlib-only constraint intact.
PowerShell on the build host:

```powershell
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
New-Item -ItemType Directory -Force .\lab-out | Out-Null
go build -o .\lab-out\labserver.exe ./lab/labserver
go build -o .\lab-out\labtool.exe ./lab/labtool/cmd/labtool
go build -o .\lab-out\evidence.exe ./lab/evidence/cmd/evidence
go build -o .\lab-out\fixturesvc.exe ./lab/fixturesvc
go build -o .\lab-out\fixtureproc.exe ./lab/fixtureproc
go build -o .\lab-out\failprog.exe ./lab/failprog
go build -o .\lab-out\sealrun.exe ./agent/cmd/sealrun
go build -o .\lab-out\sealrun-helper.exe ./agent/cmd/sealrun-helper
```

On the Windows lab machine (elevated PowerShell), the spike
mirrors steps 1–6 above with `.exe` names, `-listen
127.0.0.1:8911`, paths under `$env:TEMP\lab75`, and the
driver scripts in `lab/scripts/windows/` for readback /
battery / ground-truth capture. Fixture service install
(once, per scenario snapshot): `sc.exe create SealrunLabSvc
binPath= "<fixturesvc.exe> -name SealrunLabSvc -state
<state.jsonl>" start= demand` then `sc.exe start
SealrunLabSvc`; receipts land in the state file for the
operator to hash into evidence.
