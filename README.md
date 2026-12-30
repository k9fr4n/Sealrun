# Sealrun

Sealrun is a lightweight, open-source, cross-platform Go agent for system inventory and remote operations. It is independent of any central backoffice: the agent and any compatible server communicate through an open, documented, versioned protocol (outbound-only HTTPS/mTLS in standard mode), using a signed command catalogue, a local policy veto, and operator-signed authorisation for sensitive operations — so that a compromised server cannot invent commands.

> **Current status: v0.1 trust chain proven; phase 2 protocol specified, with local configuration, machine identity, the enrolment client, the mTLS heartbeat transport, signed catalogue synchronisation, job retrieval with signed job envelope verification, persistent job state with anti-replay and signed result transmission with audit correlation implemented.** The standalone binary verifies a signed catalogue (anti-rollback), applies a read-only local policy, runs `system.info`, and logs every execution and rejection; the six mandatory negative tests (tampered/unknown-key/downgraded catalogue, command absent from the catalogue, policy-forbidden command, parameters outside the schema) plus a positive control run end-to-end against the real binary in Windows and Linux CI. v0.1 is an architecture proof: it is **not deployable** — no server, updates or service packaging yet (ADR 0004). Phase 2 (`spec/protocol/`, protocol v1: OpenAPI, JSON Schemas, conformance vectors and examples) is specified, and its implementation slices now exist locally: strict agent-configuration loading/validation (`sealrun config validate`) and machine identity generation/storage (`sealrun identity init` / `sealrun identity show`, see [`docs/configuration.md`](docs/configuration.md)), the enrolment client (`sealrun enrol`, see [`docs/enrolment.md`](docs/enrolment.md)): the agent can enrol **once**, foreground, over fingerprint-pinned TLS (no TOFU, no public-CA fallback) and store its client certificate, CA bundle and job-signing key under `<state>/enrolment/`; and the mTLS transport with `sealrun serve` (see [`docs/transport.md`](docs/transport.md)), a foreground loop that **heartbeats and synchronises the signed catalogue** (conditional fetch, v0.1 verification, atomic installation, last-good retention — see [`docs/catalogue-sync.md`](docs/catalogue-sync.md)) — job retrieval and signed job envelope verification are implemented in `agent/internal/jobs` (see [`docs/job-verification.md`](docs/job-verification.md)), and persistent job state with anti-replay (`agent/internal/jobstate`, see [`docs/job-state.md`](docs/job-state.md)) is now wired into `sealrun serve`: the polling loop runs in production, verified jobs execute exactly once through the v0.1 pipeline with durable per-job records, and duplicate deliveries return the known result without re-executing. Result transmission is implemented (`agent/internal/results`, see [`docs/result-transmission.md`](docs/result-transmission.md)): terminal results are signed with the machine identity key, queued durably under `<state>/results/` with pinned bounds, and transmitted idempotently to `POST /v1/jobs/{job_id}/result` with the pinned response table, backoff and queue-full behaviour, each acknowledgement correlated in the audit log by a `result_transmission` entry. Phase 2 communication is now proven end-to-end against a test-only reference server over real mTLS, including the compromised-server negative scenarios (hostile jobs/catalogues/TLS, replay across restart, result conflict): enrolment, heartbeat, catalogue sync, job execution and signed result acknowledgement hold against a hostile server. Phase 3 has begun: the operator-authorisation specification and agent-side verifier are implemented (`agent/internal/operatorauth`, see [`docs/operator-authorisation.md`](docs/operator-authorisation.md)): DSSE/Ed25519 authorisations bound to one sensitive job, locally provisioned operator anchors, a persistent single-use replay store, the `operator-authorisation.v1` heartbeat capability hint, and the closed 46-code registry. The privileged helper and typed IPC are also implemented (`agent/cmd/sealrun-helper`, `agent/internal/helper`/`helperipc`/`helperclient`, see [`docs/privileged-helper.md`](docs/privileged-helper.md)): a separate minimally-privileged binary re-verifying authorisations independently over a length-prefixed strict-JSON protocol with peer authentication, a local allowlist and its own replay/audit state. The first sensitive command, `service.restart`, is now wired end-to-end through that helper (`agent/internal/servicerestart`, see [`docs/sensitive-commands.md`](docs/sensitive-commands.md)): catalogue declaration, operate-mode policy with an exact `sensitive_services` allowlist, the operator authorisation, and the helper's own allowlist are all required, and the production helper carries real stdlib-only backends (systemd D-Bus on Linux, SCM on Windows) — proven against fakes; the Linux polkit rule is now installed by the Linux packages (see [`docs/linux-packaging.md`](docs/linux-packaging.md)) and the Windows SCM rights remain to be packaged by the Windows packaging sibling, so a production helper without its platform grant still fails closed. This is still not production: Linux service packaging exists but no installed-service restart proof on a booted systemd system or compromised-server proof against the real packaged binaries yet, and signed agent update is implemented agent- and helper-side (update-root DSSE manifests verified independently by both, helper-only pair installation with health-checked rollback; see [`docs/update.md`](docs/update.md)) with its assembled production proof deferred to the final phase-3 sibling, no shippable server exists in this repository, certificate renewal and trust-anchor rotation are implemented agent-side (`POST /v1/renew`, `GET /v1/trust-anchors`; see `docs/key-rotation.md`), and pinned signed revocation lists are implemented agent-side (`GET /v1/revocations` courier bundle, per-role anti-rollback and 24 h/7-day staleness bounds, emergency files, the helper mirror, and the own-certificate terminal state with fresh-key re-enrolment; see `docs/revocation.md`) so an expired certificate needs re-enrolment only when renewal never succeeded, audit-log protection is implemented (schema version 2 hash chain with signed genesis/migration/rotation/startup checkpoints, persisted head anchor, retired-generation public-key records, `sealrun audit verify`/`export` signed bundles, a separately chained helper log, and fail-closed `audit_chain_invalid` startup/run/gate behaviour; see `docs/audit-log.md` — unanchored tail truncation remains undetectable in principle and tampered-log startup refusal against the real packaged binaries is deferred to the production security suite), Windows ACLs are not claimed (phase 3), and nothing in this repository is deployable against a phase 2 server or production.

## Key principles

- **Minimalist agent** — no business logic in the agent; features evolve mainly server-side.
- **Independence and interoperability** — the agent depends on no particular backoffice; the public protocol allows alternative servers (and agents) to be developed.
- **Native security** — no remote command executes without validation of the trust rules.
- **Cross-platform, low footprint** — Windows and Linux (macOS planned), one standalone Go binary per platform/architecture, minimal resource consumption.
- **Interchangeable transport** — HTTPS as standard; the transport is never a source of trust.

## Architecture summary

The agent is an autonomous component of four building blocks, applied in order:

```text
Transport → Trust Engine → Policy Engine → Execution Engine
```

Results follow the reverse path. Command implementations are compiled into the agent binary (native executors preferred); the signed catalogue is an authorisation manifest only — it never contains scripts or execution definitions. The agent knows nothing of backoffice pages, widgets, dashboards or server business rules.

## Security model summary

The exact promise, attackers considered and accepted residual powers of a compromised server are defined in the [threat model](docs/THREAT_MODEL.md). In short: a compromised server — or any actor controlling the transport — cannot make an agent execute a command unless it is implemented in the binary, declared in a trusted signed catalogue (anti-rollback), allowed by the immutable-by-the-server local policy, valid against its declared schema, and, beyond read-only, backed by an operator-signed authorisation bound to the machine, command, parameters, expiry and a unique nonce. Trust roots (catalogue, operator, update, enrolment CA) are separate; no private signing key resides on the operational server.

## Build and test

Requirements: Go, at the version recorded in `go.mod` (the single source of truth for CI). The project uses only the Go standard library plus the single direct dependency `gopkg.in/yaml.v3`, and builds with `CGO_ENABLED=0`.

From the repository root, on Linux or macOS:

```bash
gofmt -l .
go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./... -count=1
go list -m all
CGO_ENABLED=0 go build -trimpath -o /tmp/sealrun ./agent/cmd/sealrun
/tmp/sealrun --help
/tmp/sealrun --version
/tmp/sealrun --nonsense; echo $?
```

On Windows PowerShell:

```powershell
gofmt -l .
go vet ./...
$env:CGO_ENABLED = "0"; go build ./...
$env:CGO_ENABLED = "0"; go test ./... -count=1
go list -m all
$env:CGO_ENABLED = "0"; go build -trimpath -o sealrun.exe ./agent/cmd/sealrun
.\sealrun.exe --help
.\sealrun.exe --version
.\sealrun.exe --nonsense; $LASTEXITCODE
```

To stamp a version and commit into a build with linker flags:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/k9fr4n/sealrun/agent/internal/buildinfo.Version=0.1.0 -X github.com/k9fr4n/sealrun/agent/internal/buildinfo.Commit=<sha>" -o sealrun ./agent/cmd/sealrun
```

### Vulnerability and static analysis gates

CI runs two additional gates on push, on pull requests, and weekly by
schedule (cron `17 6 * * 1`, Mondays 06:17 UTC; scheduled runs execute
on the default branch only):

- `govulncheck` (`golang.org/x/vuln/cmd/govulncheck`), source mode,
  text format — fails on any reachable vulnerability finding.
- `staticcheck` (`honnef.co/go/tools/cmd/staticcheck`) — fails on any
  finding. Its check set is pinned in the root `staticcheck.conf`:
  `checks = ["all", "-ST1000"]`.

Each gate is a matrix over linux/windows × amd64/arm64 running on
`ubuntu-latest` with `GOOS`/`GOARCH` set per leg. Any finding fails
the job; there is no error-swallowing, output filtering or
suppression.

The exact tool versions are pinned as workflow-level environment
variables at the top of `.github/workflows/ci.yml`
(`GOVULNCHECK_VERSION`, `STATICCHECK_VERSION`). The tools are
installed outside the module with `go install <pkg>@<pin>`; they
never enter Sealrun's `go.mod`/`go.sum`.

Run them locally with the same pins, from the repository root, on
Linux or macOS:

```bash
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
"$(go env GOPATH)/bin/govulncheck" -version
"$(go env GOPATH)/bin/staticcheck" -version
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/govulncheck" ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/govulncheck" ./...
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/staticcheck" ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/staticcheck" ./...
```

Windows PowerShell equivalents (same pins; set `GOOS`/`GOARCH` per
leg, `arm64` is also a CI leg):

```powershell
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
& "$(go env GOPATH)\bin\govulncheck.exe" -version
& "$(go env GOPATH)\bin\staticcheck.exe" -version
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
& "$(go env GOPATH)\bin\govulncheck.exe" ./...
& "$(go env GOPATH)\bin\staticcheck.exe" ./...
```

Tool bumps are manual. Dependabot cannot bump `go install` pins in
workflow environment variables, and the tools must not be moved into
`go.mod` to make it do so. Procedure: confirm the latest stable
release of each tool (no pre-release, no pseudo-version) compatible
with the Go version in `go.mod`; bump the env pin in
`.github/workflows/ci.yml` in a dedicated small PR and update the
example commands above to match; expect a new tool version to
possibly flag existing code — fix trivial findings in that PR or
report non-trivial ones, never weaken a gate to get green. Review
the pins monthly and whenever the Go version in `go.mod` moves
(staticcheck releases support a bounded Go version range).

## Run a command (standalone)

```text
sealrun run <command-id> [--catalogue PATH] [--trust-dir PATH]
                         [--policy PATH] [--state-dir PATH]
                         [--params JSON]
```

`run` is recognised only as the first argument; the command ID is the
single positional argument immediately after it and flags follow the ID
only, each at most once, as `--name value` or `--name=value`.
`system.info` is the only command in this build. Defaults when a flag is
absent: `--catalogue <state>/catalogue.json`, `--trust-dir
<config>/trust`, `--policy <config>/policy.yaml` and `--state-dir
<state>`, where `<config>`/`<state>` are the OS-standard locations from
the `paths` package (`%ProgramData%\Sealrun\` plus `state\` on Windows,
`/etc/sealrun/` plus `/var/lib/sealrun/` on Linux). `--params` defaults
to `{}`. For `run` there is no agent-configuration-file lookup and no
environment-variable configuration; path overrides are CLI flags only.
(The phase-2 `config validate` and `identity init`/`show` commands do
read `config.yaml` — see [`docs/configuration.md`](docs/configuration.md) —
and create identity material only via the explicit `identity init`;
`sealrun enrol` additionally reads `config.yaml` and performs the
single pinned enrolment request — see [`docs/enrolment.md`](docs/enrolment.md);
`sealrun serve` reads `config.yaml`, heartbeats over mTLS and synchronises
its signed catalogue — see [`docs/transport.md`](docs/transport.md) and
[`docs/catalogue-sync.md`](docs/catalogue-sync.md).)

Execution is **fail-closed**: it requires a signed catalogue in the
trust directory, anti-rollback acceptance, the command declared in the
catalogue and implemented in the binary, a supported platform, local
policy authorisation, and parameters matching the catalogue schema. A
missing catalogue, trust store or policy refuses the run; nothing
executes. `system.info` itself is read-only and writes nothing; the
`run` pipeline's only write is the anti-rollback state file under the
state directory (plus creating that directory if absent). Full details
are in [`docs/system-info.md`](docs/system-info.md).

Exit codes: `0` success (or help/version), `1` execution failure or
timeout, `2` usage error (stderr message plus usage text, no JSON), `3`
trust/policy/parameter rejection (command not executed). For `run` the
process exit code always equals the envelope `exit_code`.

One example success envelope (placeholder values):

```json
{"job_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b","status":"success","exit_code":0,"started_at":"2026-12-28T10:00:00Z","finished_at":"2026-12-28T10:00:00Z","stdout":"","stderr":"","data":{"hostname":"ws-042","os":"linux","os_version":"Debian GNU/Linux 12 (bookworm)","arch":"amd64","kernel_version":"6.1.0-18-amd64","agent_version":"0.1.0-dev","uptime_seconds":86400,"boot_time":"2026-12-27T10:00:00Z"},"agent_version":"0.1.0-dev"}
```

One example rejection envelope — a missing catalogue refuses before
anything else is considered:

```json
{"job_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b","status":"rejected","exit_code":3,"started_at":"2026-12-28T10:00:00Z","finished_at":"2026-12-28T10:00:00Z","stdout":"","stderr":"","data":null,"agent_version":"0.1.0-dev","error":{"code":"catalogue_missing","message":"catalogue file is missing"}}
```

Standalone trust note: whoever can write the trust directory and the
policy file and invoke the binary locally is the local administrator
(threat model §3 assumptions and §4.5). The path flags do not weaken
the future service-mode model, because packaging (a later phase) fixes
the paths and ACLs for service mode (see [`docs/windows-packaging.md`](docs/windows-packaging.md) and [`docs/linux-packaging.md`](docs/linux-packaging.md)) and the service accounts own them. Standalone mode
applies the same trust rules as remote mode — catalogue signature,
anti-rollback, policy veto, parameter schema — it is not a bypass; it
only lets the local administrator choose where the trust material
lives.

## Documentation

- [`docs/system-info.md`](docs/system-info.md) — the `run` pipeline, result envelope, `system.info` fields and enforcement limits.
- [`docs/configuration.md`](docs/configuration.md) — phase-2 agent configuration (`config.yaml` schema, defaults and bounds, out-of-band `ca_fingerprint` provisioning, proxy rule) and machine identity files/permissions.
- [`docs/enrolment.md`](docs/enrolment.md) — the enrolment client (`sealrun enrol`: token handling, fingerprint-pinned TLS bootstrap, response validation, atomic artefact persistence, re-enrolment, audit entries and the failure table).
- [`docs/transport.md`](docs/transport.md) — the mTLS transport and heartbeat (`sealrun serve`: pinned TLS/HTTP profiles, explicit CONNECT proxy, three-kind error classification, heartbeat payload and hint clamping, backoff, audit entries and operator failure modes). The heartbeat loop the catalogue sync runs beside; still not deployable.
- [`docs/catalogue-sync.md`](docs/catalogue-sync.md) — signed catalogue synchronisation (`sealrun serve` beside the heartbeat: local-only trust anchors reloaded per attempt, conditional fetch with the pinned etag, the exact response table, v0.1 verification reuse, atomic installation and crash ordering, the snapshot holder job verification consumes, schedule/hint/backoff bounds, startup load, status and audit behaviour). Not deployable.
- [`docs/operator-authorisation.md`](docs/operator-authorisation.md) — phase-3 operator authorisation (`#39`): DSSE envelope and exact payload, canonical effective-parameter digest, local operator trust anchors, validity window and binding, the extended pipeline (steps 11a–21), the persistent replay store, audit/status rules and the closed 46-code registry. Specification and verifier only: **production `sealrun serve` still executes no sensitive command** (sensitive execution is not yet enabled).
- [`docs/privileged-helper.md`](docs/privileged-helper.md) — phase-3 privileged helper and typed IPC (`#40`): the separate `sealrun-helper` binary, length-prefixed strict-JSON framing and exact request/response schemas, Linux socket / Windows pipe peer authentication, the 13-step independent verification pipeline, helper allowlist/anchors/state/audit formats, and the agent-side client library. Helper and protocol only: **production `sealrun serve` still executes no sensitive command and the production controller refuses dispatch** until the packaging siblings land.
- [`docs/linux-packaging.md`](docs/linux-packaging.md) — phase-3 Linux service packaging: `.deb`/`.rpm`/tarball artefacts, `sealrun`/`sealrun-helper` systemd units with enumerated hardening, pinned accounts, directories and permissions, sysusers/tmpfiles integration, the exact one-verb polkit grant and its verb-level residual stated plainly, first-configuration and enrolment hand-off, and install/upgrade/remove/purge semantics. Smoke-tested in distribution containers; booted-system proof under real systemd is deferred (see the document's proof status).
- [`docs/windows-packaging.md`](docs/windows-packaging.md) — phase-3 Windows service packaging: per-machine unsigned MSIs (WiX 5.0.2, amd64/arm64) installing `Sealrun` (agent, `NT SERVICE\Sealrun` virtual account — never SYSTEM) and `SealrunHelper` (SYSTEM) services with pinned failure actions, required-privilege lists, service-object DACLs and the exact `%ProgramData%\Sealrun` ACL table, the hardened helper pipe DACL, Event Log sources, documented `icacls` provisioning, and install/upgrade/repair/uninstall semantics that preserve all state. Smoke-tested on Windows CI against the real MSI; arm64 install and a package-level `service.restart` end-to-end remain unproven (see the document's proof status).
- [`docs/runbook.md`](docs/runbook.md) — the operator runbook: install, first configuration and provisioning, enrolment, day-to-day operation, signed-update approval, rotation watch, audit verification/export, failed-state recovery rules and uninstall — executable as written against the packaged build (see also the production-status section below).
- [`docs/key-ceremony.md`](docs/key-ceremony.md) — the key ceremony: per-root generation, custody, backup, rotation and revocation, the compromised-root boundaries, and the ceremony record checklist.
- [`docs/incident-playbooks.md`](docs/incident-playbooks.md) — incident playbooks per scenario family (compromised server, stolen job-signing key, stolen operator key, revoked anchor, revoked machine certificate, broken audit chain, bad update, helper compromise suspicion): detection codes, evidence preservation, containment, eradication and recovery verification.
- [`docs/job-verification.md`](docs/job-verification.md) — job retrieval and signed job envelope verification (`GET /v1/jobs` polling with the 5-second floor and shared backoff, strict batch/envelope/payload decoding, DSSE verification against the enrolment-pinned job-signing key, the exact 13-step pipeline, the `Store` hand-over interface, acknowledgement/redelivery semantics, status and audit behaviour). Implemented and tested; production `sealrun serve` starts it with the persistent job store (see [`docs/job-state.md`](docs/job-state.md)); not deployable.
- [`docs/job-state.md`](docs/job-state.md) — persistent job state and anti-replay (`<state>/jobs/` per-job records, the 19-field schema and load validation, the state machine, the duplicate decision table, persist-before-execute with the audit flag and startup scan, crash windows W1–W7, retention/pruning with the replay proof, corrupt-state fail-closed behaviour and operator recovery, and the single-instance lock). Managed mode executes verified jobs exactly once; terminal results are transmitted by the result-transmission sibling; not deployable.
- [`docs/result-transmission.md`](docs/result-transmission.md) — signed result payload and DSSE signing with the machine key, the durable offline queue (`<state>/results/`, 128 entries / 64 MiB, reconciliation and acknowledgement ordering), the exact server-response table, retry backoff, queue-full behaviour, `result_transmission` audit correlation, and operator handling of conflicts/quarantine. Results are transmitted and acknowledged; the reference server and negative end-to-end suite are still pending; not production.
- [`docs/audit-log.md`](docs/audit-log.md) — the local audit log: schema version 2 hash chain over canonical entry bytes, signed genesis/migration/rotation/startup checkpoints, retired-generation public-key records, the persisted head anchor, `sealrun audit verify`/`export` with signed bundles, the helper's separate chained log, fail-closed `audit_chain_invalid` behaviour, honest detection limits (unanchored tail truncation undetectable in principle), and the administrator recovery procedure.
- [`spec/protocol/`](spec/protocol/README.md) — phase 2 protocol v1 specification (OpenAPI, JSON Schemas, conformance vectors, examples). The specification is implemented locally for configuration, machine identity, enrolment, heartbeat, catalogue synchronisation, job verification, persistent job state and result transmission (wired into production `serve`); the agent executes network jobs exactly once and transmits their signed results until acknowledged.
- [Roadmap and detailed plan](docs/ROADMAP.md) — full project plan, phases and acceptance criteria.
- [Threat model](docs/THREAT_MODEL.md) — security promise, assumptions, attackers and scenarios.
- Architecture Decision Records:
  - [ADR 0001 — Signed catalogue as authorisation manifest](docs/adr/0001-catalogue-authorisation-manifest.md)
  - [ADR 0002 — Separate trust roots and signature format](docs/adr/0002-separate-trust-roots.md)
  - [ADR 0003 — Privilege model](docs/adr/0003-privilege-model.md)
  - [ADR 0004 — v0.1 scope](docs/adr/0004-v0-1-scope.md)
  - [ADR 0005 — Apache-2.0 licence](docs/adr/0005-apache-2-0-licence.md)
- [Security policy](SECURITY.md) — how to report vulnerabilities responsibly.

## Production status

The phase 3 exit proof is assembled at the level current CI
can reach, and this table is the claim. Each row names its
evidence exactly; a row marked as an approximation is **not**
claimed as live-system proof, and the residuals under it stay
open until proven on booted representative systems. Scenario
names below are checked against the test tree by
`TestPhase3DocsConsistency`.

| Criterion | Evidence | Platforms | Status |
|---|---|---|---|
| Enrolment, heartbeat, catalogue sync, read-only job, signed result against a hostile-capable reference server | `TestPhase2ReferenceServer` | Linux, Windows | Proven |
| Operator-authorised `service.restart` dispatched exactly once through poller, executor, client and a real helper server to the fixture service | `TestPhase3AssembledServiceRestartThroughRealHelper` | Linux, Windows | Proven at the assembled seam; installed supervision is the approximation named under packaging below |
| Compromised server holding only the job-signing key cannot cause a sensitive operation (missing, forged, job-key-signed, rebound, wrong-machine and out-of-window authorisations refused; non-allowlisted service and shell-shaped names refused before dispatch) | `TestPhase3CompromisedServerOperatorTable` | Linux, Windows | Proven |
| Authorisation replay refused at the persistent reservation; exact redelivery never re-executes | `TestPhase3ValidAuthorisationAndReplay`, `TestPhase3AssembledServiceRestartThroughRealHelper` | Linux, Windows | Proven |
| Valid authorisation with no helper installed terminates without execution or fallback | `TestPhase3ValidAuthorisationAndReplay` | Linux, Windows | Proven |
| Root separation in the assembled system (operator-signed catalogue and job refused; wrong-root update manifests refused) | `TestPhase3StolenOperatorKeyBounds`, `TestPhase3MaliciousUpdateOffers` | Linux, Windows | Proven |
| Stolen operator key bounds (catalogue and policy still bind it) and revocation stopping it selectively | `TestPhase3StolenOperatorKeyBounds` | Linux, Windows | Proven; residual power documented in the key ceremony and playbooks |
| Helper IPC peer attacks (non-agent peer, malformed and oversized frames) refused, helper survives | `TestHelperWrongPeerRefusedBeforeParsing`, `TestHelperFramingRefusals` | Linux, Windows | Proven in the helper suite; real installed accounts are the packaging approximation below |
| Revocation forgery ignored, genuine revocation selective, stale and withheld lists fail sensitive admission closed while read-only continues | `TestPhase3RevocationForgeryWithholding` | Linux, Windows | Proven |
| Trust-anchor rotation (genuine successor bundle accepted and used; forged bundle refused) | `TestPhase3TrustAnchorRotation`, `TestAcceptFirstBundleAndEffectiveSet` | Linux, Windows | Proven for the catalogue role assembled; other roles in-process |
| Machine certificate renewal mechanics and expired-certificate startup refusal | `TestRenewalHappyPathSwapAndRetirement`, `TestPhase3ExpiredClientCertificateRefused` | Linux, Windows | Proven in-process and at startup; live renewal timing is not separately claimed |
| Audit tampering detected; tampered-log startup refusal end-to-end on the real binary with the log byte-unchanged | `TestPhase3AuditTamperStartupRefusal` | Linux, Windows | Proven |
| Corrupt state per family: job state startup refusal, update state disabling updates only, revocation state stopping admission only | `TestPhase3CorruptJobStateStartupRefusal`, `TestPhase3CorruptUpdateStateDisablesUpdatesOnly`, `TestPhase3CorruptRevocationStateStopsAdmissionOnly` | Linux, Windows | Proven |
| Malicious update offers (unsigned, wrong-root, downgraded, expired, tampered artefacts) refused with installed hashes unchanged; genuine update-root manifest staged and held by the same hostile courier | `TestPhase3MaliciousUpdateOffers` | Linux, Windows | Proven at verification and staging; installation and rollback under real supervision are the approximation below |
| Packaging smoke: install, start, stop, restart, upgrade, rollback hooks, uninstall, identities, permissions and ACLs, no inbound listening port | `TestPhase3SocketDirectoryAndAccountsPinned`, `TestPhase3SupervisionHooksPinned` plus the linux-smoke and windows-smoke CI jobs | Linux containers, Windows amd64 runner | Approximation: PID 1 systemd with full hardening (including the helper reaching the system bus under a private network namespace), live polkit grant and denial, real arm64 MSI install, packaged restart and rollback under installed supervision are named residuals, not CI-proven |
| Fuzz targets per actual decoder family with committed seed corpora, bounded campaigns in CI | `FuzzCatalogueEnvelopeDecode`, `FuzzJobEnvelopeDecode`, `FuzzJobBatchDecode`, `FuzzOperatorAuthorisationDecode`, `FuzzResultEnvelopeDecode`, `FuzzResultAckDecode`, `FuzzHelperIPCRequestDecode`, `FuzzHelperIPCResponseDecode`, `FuzzConfigStrictDecode`, `FuzzAuditLineParse`, `FuzzHeartbeatResponseDecode`, `FuzzTrustBundleDecode`, `FuzzRevocationsResponseDecode`, `FuzzRevocationListDecode`, `FuzzEnrolmentStateDecode`, `FuzzDecodePayload` | Linux CI (seed replay on both) | Proven within the pinned per-target time bounds stated in the workflow |
| Race detector over the pinned concurrency-sensitive packages; vulnerability and static gates at pinned versions with no new exclusions | CI test job race step and the `govulncheck` / `staticcheck` jobs | Linux CI for race; all four platform legs for the static gates | Proven in CI as configured |
| Operator documentation complete and internally consistent | `TestPhase3DocsConsistency` | Both (source-level check) | Proven |

Deferred sibling criteria, mapped (by title; disposition
follows the table above):

| Sibling (by title) | Deferred criterion disposition |
|---|---|
| phase3: privileged helper and typed IPC | Peer, framing and dispatch proofs in the helper suite plus the assembled control; installed accounts and live polkit under the packaging approximation |
| phase3: first sensitive command service.restart via the privileged helper | Assembled exactly-once dispatch proven; real restart under installed systemd unit plus polkit and under Windows SCM identity remain the named packaging residuals |
| phase3: Linux service packaging (.deb, .rpm, tarball, systemd, polkit) | Container smoke plus content pins proven; PID 1 hardening, system-bus reachability under a private network namespace, live polkit grant and denial, and end-to-end restart through installed packages remain residuals |
| phase3: Windows service packaging (MSI, services and ACLs) | amd64 MSI smoke proven; real arm64 install and packaged service.restart end-to-end remain residuals |
| phase3: certificate renewal and trust-anchor key rotation | Catalogue rotation assembled end-to-end; renewal proven in-process; withheld and substituted artefacts covered by the revocation and bundle rows above |
| phase3: revocation lists for trust anchors and machine certificates | Withholding, selective delivery and forgery opponents proven assembled; corrupt-state fetch short-circuit follows the merged implementation |
| phase3: audit log hash chain, signed checkpoints and verifier | Tampered-log startup refusal proven end-to-end on the real binary |
| phase3: signed update | Compromised-server offers and staging proven on the real binary; rollback under real systemd or SCM supervision remains a residual |

Residuals that stay phase 4 or operational acceptance, never
claimed here: relay and offline operation, macOS, real-network
validation beyond loopback and CI runners, hardware-backed key
storage, and the live-system proofs named in the packaging row
(booted systemd and SCM supervision, live polkit decisions,
arm64 Windows installation). "Production ready" may be claimed
for a deployment only when its row evidence is green on both
operating systems in CI **and** the deployment organisation
accepts or locally discharges the named residuals — typically
by proving the packaged services on representative booted
hosts before fleet rollout. Nothing in this table rounds an
approximation up to a proof.

## Licence

Apache-2.0 — see [LICENSE](LICENSE).
