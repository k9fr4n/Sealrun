# Sealrun Threat Model

Status: phase 0, design document. This model describes what Sealrun promises, what it does not promise, and under which assumptions. Any change to the protocol or the agent that modifies one of these properties must update this document in the same pull request.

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
