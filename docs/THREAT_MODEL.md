# Sealrun Threat Model

Status: phase 4C hardening review (issue #74), covering the promise as implemented through phase 4B. This model describes what Sealrun promises, what it does not promise, and under which assumptions. Any change to the protocol or the agent that modifies one of these properties must update this document in the same pull request.

## 1. Security promise

Sealrun's promise is precise and verifiable:

> A compromised server — or any actor controlling the transport — cannot cause a Sealrun agent to execute a command that does not satisfy **all** of the following conditions:
>
> 1. the command is **implemented in the installed agent binary** on the machine (ADR 0001);
> 2. it appears in a **signed catalogue** by a trusted catalogue key, whose version is greater than or equal to the last version accepted by the agent (anti-rollback, ADR 0002);
> 3. it is **authorised by the machine's local policy**, which the server cannot modify;
> 4. its parameters satisfy the **schema** declared in the catalogue;
> 5. if it goes beyond read-only, it carries an **authorisation signed by an authorised operator**, bound to the target machine, the command, its parameters, an expiry and a unique, non-replayed nonce.

Verifiable corollaries through negative tests (ADR 0004): a tampered catalogue is rejected, a downgraded catalogue is rejected, a command absent from the catalogue is refused, a command forbidden by local policy is refused, parameters outside the schema are refused, a replayed job is refused.

What the promise does **not** say: it does not say that a compromised server is powerless. See section 5, "accepted residual powers".

## 2. Assets to protect

- **Execution integrity** of the managed machine: no execution of unauthorised code or operations.
- **Confidentiality of collected data**: system inventory, command results, local logs.
- **Local private keys**: machine identity (mTLS), never exported.
- **Trust keys**: catalogue, operator, update, enrolment CA (separate, ADR 0002).
- **Local policy and anti-replay state**: accepted catalogue version, nonces and jobs already processed, audit log.
- **Machine availability**: the agent must not become a local denial-of-service vector (CPU, memory, disk, child processes).

## 3. Explicit assumptions

1. The operating system of the managed machine is not compromised at kernel or local administrator level. An attacker with root/SYSTEM on the machine is out of scope: they can replace the binary, the policy and local state.
2. The installed agent binary is authentic (update signature verified, ADR 0002) and its embedded trusted public keys are those intended by the administrator.
3. The private keys for the catalogue, operator and updates are kept off the operational server; their compromise is treated as a distinct scenario (section 4), not as a nominal case.
4. The machine's clock is approximately correct. Expiries are defence in depth; the principal protection against replay is persistent state (nonce/job), not the clock.
5. The local administrator who writes the local policy is trusted; the local policy is a veto, not a boundary against them.
6. Command implementations compiled into the agent are reviewed: a read-only command must have no side effect, including via its parameters.

## 4. Attackers and scenarios

### 4.1 Compromised server

The attacker fully controls the server the agent connects to: they choose the proposed jobs, their parameters, their pace, and read all returned results. They hold neither the catalogue key, nor the operator keys, nor the update key.

- They cannot invent a command, nor modify the catalogue, nor bypass local policy, nor authorise a sensitive operation (section 1).
- Their residual powers are real and are enumerated in section 5.

### 4.2 Network attacker (MITM, DNS, malicious relay)

The attacker controls the network path between the agent and the server, including a possible relay (Relay mode).

- mTLS authenticates the server and the machine; the transport is never a source of trust: every job and every catalogue are verified cryptographically independently of the channel.
- The attacker can block or delay traffic (network denial of service, accepted), replay captured messages (countered by persistent anti-replay state and expiries), or attempt to present an older catalogue (countered by anti-rollback).

### 4.3 Malicious or downgraded catalogue

A forged, tampered catalogue signed by an unknown key, or an authentic but older catalogue than the last accepted version (for example reintroducing a command withdrawn due to a vulnerability).

- Invalid signature or unknown key: rejection, logging of the reason.
- Version lower than the locally persisted version: rejection, even if the signature is valid.
- The catalogue contains no execution definition (ADR 0001): even a validly signed catalogue can only authorise commands already present in the binary.

### 4.4 Malicious operator or compromised operator key

The attacker holds a valid operator authorisation key.

- They can authorise the sensitive operations that this key is entitled to authorise, on machines where local policy permits them. This is a power by design: the operator key is a trust root.
- Mitigations: operator keys scoped by perimeter (team, fleet, risk level), short authorisation lifetimes, strict binding of machine + command + parameters + nonce, local audit log of every authorisation used, documented revocation procedure (ADR 0002).
- A compromised operator key grants neither the catalogue, nor updates, nor enrolment of new machines: the roots are separate.

### 4.5 Non-privileged local user

A local account without privileges on the managed machine.

- They can neither read the machine private key, nor modify the local policy, the accepted catalogue, the anti-replay state or the audit log (file permissions of the service account, ADR 0003).
- They cannot use the agent as a privilege escalation: the agent runs non-privileged and the privileged helper receives only typed and validated requests, never a free command (ADR 0003).
- Local standalone mode applies the same trust rules as remote mode; it is not a bypass.

### 4.6 Compromised agent

The agent binary or process is compromised (execution vulnerability, compromised dependency).

- Out of promise for the machine concerned: a compromised agent can lie about its results and abuse the rights of its service account.
- Containment by design: non-privileged account, separate minimal helper, no global signing key on the machine (only the machine identity key resides there, revocable on the server side), resource and output limits.
- The signed build and update chain (ADR 0002) is the principal defence; it must be treated as a critical surface.

### 4.7 Long operations (phase 4B)

A scheduled or long-running operation adds no new wall and
removes none: catalogue, local policy (including maintenance
windows and ceilings), single-use operator authorisation and
the helper's independent allowlist/replay/record re-checks all
apply exactly as for `service.restart`, and the intention is
persisted before dispatch. A compromised server can flood
admissions (burst 1, concurrency/lock caps and bounded
state/queue files bound the damage), withhold
acknowledgements (the queue reserve rule then blocks new
admissions instead of losing outcomes), or replay a captured
admitting job (step 20c recognises only the proven-identical
binding and replays nothing; a binding mismatch is
`job_replay` while other binding-only failures keep their
own codes). Scheduling is not standing delegation: the
helper executes one recorded intention at `execute_at` after
allowlist/state/cancellation re-checks, inside family
ceilings, and `outcome_unknown` is terminal and never retried.
The heartbeat carries two bounded counters and nothing else;
operation state stores digests and lock hashes, never target
names. See [`docs/long-operations.md`](long-operations.md).

Service start/stop and scheduled reboot (issue #70) add
concrete walls and residuals to that paragraph: a fourth
compiled wall, the critical-service denylist, refuses
start/stop for Sealrun's own units, `dbus`/`systemd-*` on
Linux and the core Windows service set (case-insensitive
for the denylist only) even when both allowlists name the
target and a genuinely valid authorisation binds it; it is
checked agent-side and again helper-side and cannot be
edited by catalogue, policy or allowlist file — but it
deliberately does not yet apply to `service.restart`
(documented asymmetry pending a separate decision).
`w32time` is not denylisted, so an authorised stop can
disturb clock synchronisation; that clock risk is accepted
and stated. Polkit bounds a compromised helper only to
unit start/stop/restart plus logind reboot (verb-level,
not unit-level: polkit cannot read the allowlists), and
the Windows shutdown privilege is machine-wide while it is
enabled around the single initiation call, though no force
flag or free-text message exists. Boot-identity proof
establishes that the machine rebooted, not that Sealrun's
initiation was the sole cause if an administrator rebooted
concurrently inside the window; the outcome is still
honestly `succeeded`/`rebooted` because the authorised
effect occurred. Cancellation has three walls (catalogue,
policy, helper state check) and no operator authorisation
by design: it can only withdraw a not-yet-executed,
already-authorised reboot, and stopping the agent vetoes
execution-time window confirmation. `outcome_unknown` is
terminal and never retried automatically. Installed
proofs under real polkit/SCM grants and across a real
reboot are deferred to 4C.2.

Process termination (issue #71) adds a capability whose
central race is PID reuse. Identity binds PID, executable
base name and start second (and the native session
identifier when supplied), is re-read by the agent at
admission, by the helper at dispatch, and by the helper
again immediately before each mechanism; a changed start
time before any signal proves the authorised instance gone
and nothing else is signalled in its place. The honest
residual is same-second reuse: a new process reusing the
PID within the same second with the same name and session
is indistinguishable by this identity, bounded by the
exact-name allowlists and the 900-second authorisation
window. A compromised server still cannot widen the schema,
downgrade the risk, flip `force`, kill a critical or
protected process (compiled lists agent- and helper-side,
including kernel threads, `svchost.exe`, and both
supervision chains under 64-step ancestry walks that fail
closed), signal a group or tree (single positive PID only),
or obtain owner, command-line, path or session data. Force
needs three independent yeses and escalates once in the
normal sequence (bounded crash-before-persist residual in
[`docs/command-contracts.md`](command-contracts.md) excepted);
without them, Windows windowless processes end
`graceful_unavailable` with no silent escalation. Accepted
residuals stated plainly: an allowlisted generic name
exposes every instance of that name (including other
users' instances when `session_id` is omitted);
operation state stores only the lock-key hash, so no
process name persists agent-side; and on real Linux the
start time is currently unverifiable (no pure-stdlib
tick-rate query), so every real Linux admission refuses
identity verification and nothing is signalled — a
fail-closed degradation, not a deferral. Installed proof
(also other users' processes, Windows session/window
behaviour, protected processes, `hidepid` hosts, real PID
churn) is deferred to 4C.2.

### 4.8 Software deployment (design only, issue #73)

> Nothing in this section is implemented. There is no
> deployment command, capability, policy field, helper
> operation, endpoint or parser in the shipped agent; the
> section records the frozen design's threat analysis
> ([`docs/design/software-deployment.md`](design/software-deployment.md),
> ADR 0006) so a future implementation is reviewed against it,
> not invented under delivery pressure. Implementation is
> gated on the design's go/no-go criteria; as recorded there,
> rpm is no-go in v1 (no detection producer) and 32-bit x86
> products have no v1 manifest architecture.

Each actor below states what it can do, what it cannot do,
which pinned control decides, and what residual risk remains
assuming every control holds.

| Actor | Can | Cannot | Deciding control | Residual |
|---|---|---|---|---|
| Compromised server, including the job-signing key | Propose given manifests, withhold manifests, key sets, revocations and acknowledgements, replay within anti-replay bounds, observe operation outcomes | Mint or alter a manifest, choose a source, path or argument, widen policy, authorise an installation, downgrade a product, or install anything on a machine whose local policy does not already allow that product, publisher and source | Separate deployment root + signed catalogue + local policy + operator authorisation (four independent gates); revocation/key-set staleness bounds convert withholding into refusal | Withholding and observation remain (section 5 residual class); a fully authorised deployment by a legitimate authority still runs |
| Compromised catalogue key | Declare or undeclare commands within catalogue rules | Create the deployment commands, widen their parameter schemas, or substitute for manifest, policy or operator gates | Compiled registry caps (ADR 0001); catalogue only ever narrows | Can withhold or older-version games already bound by anti-rollback; no deployment authority gained |
| Compromised deployment signing key | Sign manifests for any product until revocation state reaches the machine, bounded by revocation staleness, manifest expiry, local allowlists, publisher verification and a separate per-machine operator authorisation | Revoke itself or others, extend its own windows, bypass policy allowlists, or install unsigned/wrong-publisher artifacts | Root-signed revocation list with freshness refusal; key-set rotation (stop-on-acceptance); the other three gates | Largest single-key power after the root, stated plainly: until revocation lands, signed-but-hostile manifests that also pass publisher and policy gates and gain an operator authorisation can install — key custody, short windows and revocation cadence are the admitted mitigations |
| Compromised deployment root | Sign anything in the deployment role: key sets, revocation lists, rescues | Rewrite catalogue, policy, operator authorisations or audit history, or repair itself remotely | Nothing remote by design; local anchor re-provisioning is the only recovery | Total deployment compromise until local re-provisioning; every other Sealrun guarantee still constrains each manifest, but a root-signed bad manifest that passes policy and operator gates installs |
| Compromised or malicious publisher | Ship a correctly signed artifact, from an allowlisted publisher, whose code and maintainer scripts / MSI custom actions execute with privilege inside the native transaction | Pass as a different publisher, alter the approved artifact bytes undetected, or obtain Sealrun script facilities | Publisher verification against the locally mapped identity; exact hash/size binding; compiled profile review stating known script/custom-action content | Publisher signature proves origin, not benevolence: hostile signed software from a trusted publisher is accepted third-party code. Allowlisting a publisher is a trust decision about its build and signing pipeline |
| Artifact substitution (source, transit or quarantine) | Serve or swap wrong bytes at the source, in transit, or in the quarantine file | Make substituted bytes pass size, SHA-256, manifest or publisher verification | Streaming size cap at artifact_size, hash before use, helper re-hash immediately before execution, pinned quarantine ownership | TOCTOU residue between helper re-hash and the pathname-based installer open, bounded to an attacker who already controls the agent service account (design section 8) |
| Downgrade to a vulnerable version | Propose an older validly signed manifest | Install any version_code below the persisted record, including after uninstallation | Monotone version_code plus the persisted high-water record; the sole exception is the root-signed, 24-hour, single-use rescue plus operator authorisation, fully audited | A rescued (lower) baseline becomes the new watermark after detection proof, permanently visible in audit — a deliberate, bounded exception |
| Interactive or hostile installer | Prompt, hang, spawn UI, demand credentials or ignore silent switches inside its native transaction | Obtain answers, arguments or licence acceptance from the server; run unbounded | Compiled silent profile (fixed invocation, timeout, exact exit-status mapping); hang becomes bounded failure or outcome_unknown | A misbehaving installer can still consume its bounded timeout and leave outcome_unknown; profile review is the gate that keeps such products out |
| Source compromise | Withhold artifacts, or serve wrong bytes | Serve a different valid product: manifest hash, size and publisher identity are bound independently of the source | Local-policy source definitions only (source_id, no server URL), HTTPS to the platform trust store, no redirects, no fallback source | Availability only: a dead or hostile source refuses deployment, never redirects trust |
| Local unprivileged attacker | Probe local files within OS permissions | Write policy, anchors, quarantine or anti-rollback state; use the helper IPC beyond peer authentication and typed operations; turn detection or download paths into file disclosure | Pinned ownership/permissions (0700 state and quarantine conventions), helper peer authentication, typed bounded IPC | The agent service account itself remains the documented boundary: its compromise can deny service and race quarantine files (above), but cannot forge trust |
| Clock manipulation | Distort local time within whatever the OS permits an attacker to change | Extend a manifest, rescue, authorisation or freshness window past its signed bounds without detection | Signed windows read on the local clock only, ±120 s skew wording inherited for operator authorisations, expiry as defence in depth over persistent anti-replay state | As in section 3 assumption 4: a sufficiently wrong clock refuses or delays work (fail-closed); it cannot manufacture validity |
| Residual powers when every control holds | The server learns which allowlisted products were installed where and when (operation outcomes); publisher code runs with privilege by design; a deployment authority can approve a bad version that policy and an operator then accept | — | Stated as the price of the feature for the go/no-go acceptance (design criterion 8), alongside data minimisation: identifiers and hashes only ever leave the machine | These powers are accepted only if the maintainer accepts them in writing at the gate; until then deployment stays unimplemented |

### 4.9 Phase 4 hardening evidence (issue #74)

Phase 4 widened Sealrun plainly. Phase 3 shipped two commands
(`system.info`, `service.restart`); phase 4A/4B compiled in
twenty commands — thirteen read-only inventory/log queries,
six sensitive long operations and one operate-risk reboot
cancellation — plus catalogue format 2, policy versions 2/3,
a signed long-operation channel, declarative checks with
signed outbound events, and six additional helper operations
behind the privileged helper. Section 4.9 is the hostile-matrix
evidence for that widened surface: what a compromised server
can and cannot do after phase 4, decided by named tests. It
adds no surface: no new command, helper operation, capability,
catalogue or policy field, endpoint, or reason code (the
closed set stays at 57). Fake, fixture and injected-fault
proof is not installed-system proof; installed-system rows
(real systemd/SCM grants, live polkit, a real reboot, real
PackageKit / Windows Update installation, the Windows race
detector) are deferred to 4C.2, and final documentation to
4C.3. The Windows race detector is likewise deferred to 4C.2:
the race step runs the pinned Linux package list from
`.github/workflows/ci.yml`, while fuzz seed corpora replay as
ordinary tests on both platforms.

| Family | Compromised server can / cannot | Deciding tests (new in #74, then cited suites) | Residual |
|---|---|---|---|
| F1 Capabilities, catalogue, policy | Job-key holder: propose jobs at pace, replay within anti-replay bounds; cannot invent or widen a command, downgrade sensitivity/risk, enlarge caps/timeouts/platforms, or make a catalogue-signed job verify (catalogue key never verifies jobs). Catalogue-key holder: declare or withhold commands only inside the compiled registry caps (catalogue may only tighten); cannot create schema, raise a cap, or substitute for policy or operator authorisation. Pipeline order is fixed: step-11 policy refusals beat step-12 schema refusals, and neither executes anything. | New: `TestValidateParametersArrayItemEnum` (array `items.enum` now enforced per item, no value echoed), `TestProcessListPipelineOrderPolicyBeforeSchema`. Cited: `TestProductionContractsExact` and the jobs pipeline suites. | The operator/job/catalogue/update roots remain single points of trust by design (section 4.4); withholding a newer catalogue is accepted (section 5). |
| F2 Read-only inventory (13 commands) | Job-key holder can repeatedly trigger every read-only command local policy allows and read everything those commands return — this exfiltration is bounded arithmetically below. Cannot exceed item/byte/timeout caps, widen a schema, use cross-command cursors, refresh caches, elevate, or obtain a helper call. Catalogue-key holder cannot raise any cap above the compiled registry. | New: `TestReadOnlyExfiltrationBoundSustainedRefill`, `TestAptSnapshotEvidenceDebianGreatestAcrossArches` (Debian-greatest, not lexicographic, evidence pick), `FuzzParseOSRelease`, `FuzzParseUptimeBoot`, `FuzzNetworkParams`, `FuzzVolumesParams`, `FuzzResourcesParams`. Cited: the per-command suites and the pre-existing fuzz targets (`FuzzParseMountinfo`, `FuzzParseDebianStream`, `FuzzSoftwareParams`, and peers in `ci.yml`). | Read-only inventory is the intended exfiltration surface; the bound is the mitigation, not its removal. Live-data pagination caveat stands as documented per command. |
| F3 Sensitive-data gates | Job-key holder cannot obtain any gated field without local policy cap plus field opt-in plus explicit request all holding; requesting a gated field without its opt-in refuses where the command pins refusal and never silently redacts. Catalogue-key holder cannot downgrade a command's sensitivity to smuggle a field past the cap. Withheld fields are not read from the source where the backend seam exposes that. | New canaries (fake source carries the token; withheld result and its serialisation carry no trace): `TestProcessListWithheldFieldsNeverLeakCanary`, `TestSessionIdentityWithheldNeverLeaksCanary`, `TestSoftwareInstallPathWithheldNeverLeaksCanary`, `TestMountPathWithheldNeverLeaksCanary`, `TestMACWithheldNeverLeaksCanary`. Cited: `TestProcessListOwnerAndCommandLineOptInRendering`, `TestSessionIdentitySuppressionAndFailure`, `TestSoftwareInventoryInstallPathRules`, `TestMACRendering`, and the volumes contract vectors. | Opted-in fields are fully exposed to any job the policy admits; the opt-in is the boundary. |
| F4 Bounded logs | Job-key holder can query only policy-allowlisted sources, metadata-only by default; message text needs cap, source allowlist and opt-in together, and is then bounded and sanitised. No parameter value becomes a path, channel or query expression. Cannot invert or widen the window beyond the pinned bounds. | New: `FuzzParseEventXML` (Windows event parser). Cited: the `logsquery` suites (`FuzzParseSyslogLine`, `FuzzParseLogsParams`, parser and window tests). | Message text, when opted in, is readable by the server by design; canary discipline covers audit and errors, not the authorised result channel. |
| F5 Checks and events | Catalogue-key holder can declare checks only from the closed type set, and default policy runs none; a flapping check coalesces inside the bounded signed queue. Job-key holder cannot forge, reorder or cross-machine-acknowledge events to delete queued records, and withholding acknowledgements saturates at pinned caps rather than growing without bound. | No new row in #74; cited: the `checks` suites and fuzz targets (`FuzzAckDecode`, `FuzzQueueDecode`, `FuzzStateDecode`) in `ci.yml`. | Check results are a declared, bounded polling oracle by design; the queue's pinned loss semantics under saturation stand. |
| F6 Long operations and channel | Job-key holder can flood admissions (bounded by burst 1 per sensitive command, family locks and bounded state/queue files), withhold acknowledgements (admissions then block instead of outcomes being lost), or replay a captured job (recognised only on exact binding; nothing re-executes). Cannot cancel running service, termination or install operations. Crash after dispatch intention without proof terminates `outcome_unknown` and is never re-emitted. | New: `TestHelperPurgeOperationRecordsTerminalOnly` (30-day pruning removes only terminal records; at-boundary and non-terminal records retained). Cited: `TestPurgeAcknowledgedTerminalsOnly` and the operations crash-injection suites. | Withholding acknowledgements is a denial-of-service the design accepts and bounds (section 5). |
| F7 Service control and reboot | Job-key holder cannot start, stop, restart or reboot anything without a single-use operator authorisation bound to the exact service/action, nor re-execute a recorded intention outside its window. Catalogue-key holder cannot widen allowlists or windows. The compiled denylist now also wins at helper refresh time (see F10). Reboot scheduling needs a maintenance window (start inclusive, end exclusive) and the helper re-checks before dispatch. | New: the start_service row of `TestHelperRefreshDenylistRefusesPersistedRecord`, `TestWindowsServiceDriverSnapshotConfigDeniedStillReturnsStatus`, `TestWindowsBackendConfigOpenDeniedKeepsStatus` (a missing query-config grant no longer loses the whole status snapshot, helper- and agent-side). Cited: `TestPolicyV3GettersAndWindows` (window start inside, end outside) and the service-control suites. | `service.restart` remains outside the denylist by documented asymmetry; `w32time` clock risk stands (see 4.7). Real polkit/SCM behaviour is 4C.2. |
| F8 Process termination | Job-key holder cannot terminate a substituted, renamed, re-sessioned or PID-reused process: identity is re-read by the helper immediately before each signal, and a swap between checks is `process_identity_mismatch` with nothing signalled. Cannot force without the force binding, signal a group/tree, or touch critical/protected processes even when allowlisted. | New: the terminate_process row of `TestHelperRefreshDenylistRefusesPersistedRecord` (denylist wins at refresh, backend never invoked). Cited: `TestTerminatePreSignalRereadMismatchRefusesSignal` and `TestHelperTerminateIdentityMismatchCrossesWire`. | Same-second PID reuse with identical name/session remains indistinguishable (stated in 4.7); real-Linux start times currently refuse fail-closed. |
| F9 Approved patch installation | Job-key holder cannot substitute, reorder, add or duplicate identifiers against the authorisation digest, choose a source/URL/script, exceed the policy list bound, install outside the window, or reboot outside the pinned policy. Catalogue-key holder gains no install authority. Per-item outcomes report only the item's own reboot flag; the driver batch aggregate (global flag folded with per-item flags) in turn folds into the operation-level reboot-pending decision without rewriting per-item labels. Unprovable evidence is `not_applicable`/`outcome_unknown`, never assumed success. | New: `TestUpdatesInstallAuthorisationBindsExactList` (reorder/substitute → `operator_authorisation_mismatch`; duplicate → `parameters_invalid` at the typed step), `TestLinuxInstalledEvidencePresentRule` (empty/unparseable evidence is not present), `TestUpdatesWindowsPerItemRebootOutcomeHonesty`, `TestUpdatesBackendBatchRebootFlagFoldsToPending` (batch flag folds into operation-level pending, per-item outcome stays `installed`), and `FuzzDecodeProbeStringArray` whose minimised crash seed is committed under `testdata/fuzz/FuzzDecodeProbeStringArray` (the decoder's array-length bound was off by the 4-byte header and panicked on truncated input; fixed with the fuzzer). Cited: the `updatesinstall` and helper updates suites. | A native mechanism can still hang to its bounded timeout and leave `outcome_unknown`; real PackageKit/Windows Update transactions are 4C.2. |
| F10 Helper IPC | A fake or compromised agent gains nothing beyond the typed allowlist: the helper re-verifies authorisation binding, allowlists and replay state itself, refuses expired or mismatched presentations fail-closed, and now re-applies the compiled denylists at refresh before any backend contact. No network listener exists to attack; peer authentication and typed framing stand as pinned in phase 3. | New: `TestHelperRefreshDenylistRefusesPersistedRecord` (persisted denylisted start/terminate records terminalise `failed`/`helper_rejected` on refresh with zero backend invocations). Cited: `TestHelperRefreshAllowlistRecheckService`, `TestHelperTerminateRefreshAllowlistRecheck`, and the helper pipeline suites. | A compromised helper itself is out of promise for that machine (section 4.6); the denylist and allowlist bound what even a validly presented request can do. |
| F11 Cross-cutting | No shell, interpreter or process-spawning path exists in the agent outside the pinned native seams under `agent/cmd/sealrun-smokeprovision` (test fixture only); hostile parameter strings are inert data or refusals. The module graph is unchanged (`go.mod`/`go.sum` untouched by #74; stdlib plus `gopkg.in/yaml.v3` only). Audit/refusal paths carry reason codes only, never parameter values. Rate limiting is a sustained token bucket, not a one-shot burst. | New fuzz targets (91 total in `ci.yml`, up from 83; 10 s per target, 30-minute job cap): `FuzzParseOSRelease`, `FuzzParseUptimeBoot`, `FuzzNetworkParams`, `FuzzVolumesParams`, `FuzzResourcesParams`, `FuzzParseAdmissionContext`, `FuzzDecodeProbeStringArray` (Linux), `FuzzParseEventXML`. Cited: `commands/noexec_test.go`, `cli/purity_test.go`, the audit-chain suites, and the pinned Linux race list in `ci.yml`. | Fakes and fixtures bound behaviour, not the installed machine: see the 4C.2 deferrals below. |

Data-exposure bound (F2, `TestReadOnlyExfiltrationBoundSustainedRefill`).
The limiter is a token bucket (`ratelimit.AllowBurst`): capacity
`RateBurst`, one token refilled per `RateIntervalSeconds`, so the
sustained ceiling per read-only command is
`OutputCapBytes × (RateBurst + 3600/RateIntervalSeconds)` bytes
per hour — for example `logs.query` 125 × 131072 = 16,384,000
bytes/hour. Summed over the thirteen production read-only
contracts at registry caps (a deliberately permissive policy
that allows every read-only command), the per-command sustained
sum is 99,827,712 bytes/hour (~95.2 MiB/hour). That sum is not
achievable under any valid policy: the shared sliding-hour
read-only cap (default and maximum 120 executions/hour, applied
in jobs `admitRate`; `TestReadOnlyHourlyCapFromPolicy` pins the
mechanism) tightens the ceiling to 20,185,088 bytes/hour
(~19.25 MiB/hour), filling the 120 executions with the largest
caps first. A stock default policy, which enables only the
commands an administrator lists, exposes strictly less; raising
exposure requires local policy changes and is exactly the local
veto section 1 promises. The same arithmetic with all
read-only commands allowed is the permissive-policy bound
stated here; there is no policy setting that raises any cap,
interval or burst above the compiled registry.

Deferred, explicitly: installed-system proof (real service
control under live polkit/SCM grants, real reboot, real patch
installation, live D-Bus/systemd hosts, Windows race-detector
execution) to 4C.2; the Windows race campaign likewise to 4C.2
per the amended acceptance criteria, with seed corpora
replaying on both platforms meanwhile. Documentation
follow-ups to 4C.3: the software-deployment design's
section 12/section 8b ordering notes and the `version_match`
64 bound in [`docs/design/software-deployment.md`](design/software-deployment.md),
and stale CLI help text. No Part 3 gap row was left without a
deterministic seam: the F7 window boundaries are pinned at the
policy function (`TestPolicyV3GettersAndWindows`), and the F8
identity swap is pinned by the pre-signal re-read suite cited
above, so neither needed a duplicate row.

#### Running the hostile matrix

Canonical commands (Go version from `go.mod`; race list copied
from `ci.yml`, Linux only):

```bash
gofmt -l .
go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./... -count=1
go list -m all
# one new fuzz target, sanity bound (CI runs 10s per target):
CGO_ENABLED=0 go test -run '^$' -fuzz '^FuzzParseOSRelease$' -fuzztime=5s ./agent/internal/commands/systeminfo/
# race: use the pinned package list in .github/workflows/ci.yml
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build ./...
```


## 5. Accepted residual powers of a compromised server

These powers are **accepted and documented**, not denied. Reducing them is a design objective; pretending they do not exist would be false.

| Residual power | Description | Mitigations |
|---|---|---|
| Read-only triggering | Triggering at will the read-only commands authorised by the catalogue and local policy | Restrictive local policy by default; local rate limit per command and globally; job quotas |
| Inventory exfiltration | Reading everything the authorised read-only commands return (inventory, volumes, services, processes according to policy) | Local policy: authorise only what is necessary; risk classification per command in the catalogue; local logging of every collection |
| Denial of service by saturation | Flooding the agent with jobs, large parameters or catalogues to verify | Local limits: maximum concurrency, parameter and result sizes, timeouts, backoff, rejection without execution beyond quotas |
| Refusal of service | No longer proposing jobs, no longer relaying results, withholding a newer catalogue | Accepted: the agent remains functional standalone; anti-rollback prevents moving backwards, not withholding |
| Metadata observation | Knowing the connection rhythm, agent version, announced capabilities (platform, architecture, compiled commands) | Minimise announced capabilities to what is necessary; no secret in the heartbeat; capability fingerprinting accepted |

By contrast, a compromised server **cannot**: execute a command absent from the catalogue or the binary, exceed read-only without a signed operator authorisation, modify local policy, downgrade the catalogue, replay an already processed job, push an update, nor enrol a new machine.

## 6. Anti-replay and idempotence

- Every job carries a unique identifier and a nonce; the agent persists the state of processed jobs (received, running, completed, rejected) before and after execution, so as to survive a crash or a reconnection.
- A job that has already completed is never re-executed: its retransmission returns the known result or an explicit rejection, never a second execution.
- A job interrupted by a crash is marked as such; any resumption requires new authorisation for sensitive operations.
- Operator authorisation nonces are single-use and persisted until expiry of the corresponding authorisation.

## 7. Out of scope

- Compromise of the kernel or of a local administrator/root account of the machine.
- Physical attacks and hardware side channels.
- Security of the backoffice itself (interface, database, server user accounts): Sealrun defines the agent contract, not the server.
- Confidentiality of results once transmitted to a legitimate server: this is the responsibility of the server operator.

## 8. Revision

This document is reviewed at each roadmap phase and at each addition of a command exceeding read-only. The v0.1 negative tests (ADR 0004) are the first automated verification of sections 1 and 5.
