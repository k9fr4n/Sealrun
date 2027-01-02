<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/sealrun-logo-dark.png">
    <img src="docs/assets/sealrun-logo.png" alt="Sealrun logo" width="460">
  </picture>
</p>

[![CI](https://github.com/sealrun/sealrun-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/sealrun/sealrun-agent/actions/workflows/ci.yml) [![Licence](https://img.shields.io/badge/Licence-Apache--2.0-blue.svg)](LICENSE) [![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8.svg)](go.mod)

**Your server can ask a machine to do something. It can never invent what to do.**

Sealrun is a small, open-source agent for Windows and Linux that collects
system information and carries out remote operations — without ever
handing the server a remote shell. The server proposes; the machine
itself decides, checks, and only then acts. If the server is taken
over tomorrow, it cannot turn your fleet into something else.

## Why Sealrun exists

Classic remote-management agents effectively ship a remote shell with
a friendly dashboard on top. That is convenient, right up until the
night the management server is compromised — because then whoever
owns the server owns every machine it can reach, and can run anything,
anywhere, at once.

Sealrun starts from the opposite assumption: the server will
eventually be compromised, so it must never be trusted with the power
to invent work. In plain words, your server can *ask* a machine to do
something. It can never *invent* what to do. A compromised server
cannot turn the fleet into a botnet, because there is no shell to
receive its imagination — only a short list of commands that were
compiled into the agent long before the attacker arrived.

## How Sealrun answers it

- **Commands are compiled into the binary.** No scripts, no shell,
  ever. A command runs only if the agent binary already implements
  it, so the server cannot introduce new behaviour by sending text.
- **A signed catalogue is the authorisation manifest.** Commands are
  declared in a catalogue signed with Ed25519/DSSE keys that live
  offline. The catalogue never contains code or execution
  definitions — it only says which compiled-in commands are
  authorised, for which platforms, with which parameter schema. The
  agent also refuses older catalogues than the last one it accepted.
- **Local policy on the machine can veto.** Each machine carries its
  own policy file, which the server cannot change. It decides whether
  the machine is read-only or may operate, and which commands — and,
  for sensitive work, which exact services — are allowed at all.
- **Sensitive operations need an operator's signature.** Restarting a
  service additionally requires a short-lived, single-use authorisation
  signed by an authorised operator and bound to this machine, this
  job, this command, and these exact parameters. The job-signing key
  a server might hold can only *ask*; it cannot authorise.
- **Outbound-only, mutually authenticated.** The agent polls its
  server over mTLS and opens no inbound listener. Nothing needs to
  reach into the machine; the machine reaches out, verifies, and
  answers with a signed result.
- **Unprivileged agent, minimal privileged helper.** The agent runs
  without administrator rights. The rare operation that truly needs
  privilege goes through a small separate helper binary that
  re-verifies everything itself — its own allowlist, its own replay
  store, its own audit log — and trusts no verdict from the agent.
- **A tamper-evident audit log.** Every execution and every refusal
  is appended to a local hash-chained log with signed checkpoints.
  Tampering is detected, and a broken chain stops the agent cold
  instead of letting it run on quietly.
- **Certificates and anchors rotate; revocations are signed.** Machine
  certificates renew, trust anchors rotate by successor bundles, and
  signed revocation lists (with staleness bounds) let a fleet stop
  trusting a compromised key.
- **Updates are signed, approved locally, and reversible.** Only the
  offline update root can authorise a new build. The default is
  manual approval on the machine; the helper alone installs, and a
  failed health check rolls back to the previous pair.

## Architecture

The server is a courier, not an authority: it carries signed
artefacts and signed questions, and the agent verifies every one of
them locally before anything happens.

```mermaid
flowchart LR
    Operator["Operator<br/>offline signing keys"]
    Server["Server<br/>untrusted courier"]
    Agent["Sealrun agent<br/>unprivileged"]
    Helper["sealrun-helper<br/>minimally privileged"]
    OS["Operating system<br/>services"]
    Operator -->|"signed authorisation<br/>for sensitive jobs"| Server
    Server -->|"jobs, catalogues and updates<br/>all signed, all verified"| Agent
    Agent -->|"typed request only"| Helper
    Helper --> OS
    Agent -->|"signed result"| Server
```

The operator signs sensitive authorisations offline. The server
delivers jobs, catalogues, revocations and update offers. The agent
checks the catalogue, local policy, parameter schema and — for
sensitive work — the operator authorisation, then either refuses
(audited, with a reason code) or executes exactly once through its
compiled-in commands. Anything privileged passes through the helper,
which checks again independently before touching the operating
system. Results travel back signed with the machine's own key.

## Security model at a glance

The full promise, assumptions and accepted residual powers live in the
[threat model](docs/THREAT_MODEL.md). The short version:

| Threat | What stops it |
|---|---|
| Compromised server invents a command | The command must be compiled into the agent binary, declared in the signed catalogue, allowed by local policy, and valid against its parameter schema. The catalogue carries no code, scripts or execution definitions. |
| Compromised server holds the job-signing key | It can only *ask*. Sensitive work still needs a fresh operator-signed authorisation bound to machine, job, command and parameters — which the server cannot mint. Its remaining power is bounded by catalogue and local policy (see "accepted residual powers" in the threat model). |
| Stolen operator key | Trust roots are separate, so this key yields neither catalogue, update nor enrolment authority. Local policy and the catalogue still bind what it can authorise, authorisations live at most 900 seconds and are single-use, and signed revocation can stop the key selectively. Within those bounds it remains powerful by design — that is why operator keys stay offline. |
| Network attacker | mTLS authenticates both ends, and the transport is never treated as a source of trust: every job and catalogue is verified cryptographically on its own. Persistent job state defeats replay; catalogue anti-rollback defeats downgrades. |
| Malicious or downgraded update | Updates need the offline update root's signature, verified independently by agent and helper. Manual approval is the default, downgrades are refused, only the helper installs, and a failed health check restores the retained previous pair. |
| Tampered audit log | Entries form a hash chain with signed checkpoints and a persisted head anchor. Verification reports any break, and startup refuses to run on a broken chain. |
| Revoked anchor or machine certificate | Signed revocation lists are checked per role with anti-rollback and staleness bounds; stale or withheld lists fail sensitive admission closed while read-only work continues. Trust anchors rotate through signed successor bundles. |

One honest limit is worth repeating here: truncating the *unanchored
tail* of an audit log is undetectable in principle. Export signed
bundles off the machine (see [`docs/audit-log.md`](docs/audit-log.md))
so the evidence is anchored somewhere an attacker cannot rewrite.

## Where Sealrun stands today

Sealrun is early, and deliberately serious about being early. Phases
0–3 are complete:

- **Phase 0 — design.** Threat model and architecture decisions
  (ADRs 0001–0005) freeze the security promise before the code.
- **Phase 1 — v0.1.** The standalone trust chain: a signed catalogue,
  a read-only `system.info`, local policy, parameter schemas and a
  local audit log, proven end-to-end by the mandatory negative tests.
- **Phase 2 — protocol.** Protocol v1 (OpenAPI, JSON Schemas,
  conformance vectors), enrolment over fingerprint-pinned TLS,
  machine identity, mTLS heartbeat, signed catalogue synchronisation,
  signed job verification, persistent anti-replay job state and
  signed result transmission — proven against a hostile-capable,
  test-only reference server.
- **Phase 3 — production security.** Operator authorisations, the
  privileged helper, the first sensitive command, Linux and Windows
  service packaging, certificate and trust-anchor rotation, signed
  revocation, the protected audit log, signed updates with rollback,
  and the production security test suites summarised in the table at
  the end of this README.

Phase 4A has landed: its contracts (compiled registry, catalogue
format 2, policy version 2, heartbeat capabilities, common result
envelope and ceilings) are frozen, and the inventory commands
build on them. Phase 4B is in progress: the long-operation
contract (4B.1) has landed, service start/stop plus
scheduled reboot (4B.2) and identity-bound process
termination (4B.3) now consume it; installed-system proof
of the new backends is deferred to phase 4C.2.

Nineteen commands exist today:

| Command | Kind | What it does |
|---|---|---|
| `system.info` | Read-only | Reports hostname, operating system and version, architecture, kernel version, agent version, uptime and boot time. Runs standalone with `sealrun run` and as a managed job. |
| `service.restart` | Sensitive | Restarts one named operating-system service through the privileged helper. In managed mode only, and only when all four conditions hold: the signed catalogue declares it in its exact compiled-in shape, local policy is in `operate` mode and names that exact service, a fresh single-use operator authorisation bound to the job is present, and the helper's own allowlist and re-verification agree. |
| `system.resources` | Read-only | Reports logical CPU count, CPU utilisation over a bounded sample window, load averages (Linux; `null`/`not_supported` on Windows), and memory and swap/pagefile numbers — partial results with exact unavailable reasons when a source cannot be read. See [`docs/command-contracts.md`](docs/command-contracts.md). |
| `storage.volumes` | Read-only | Lists at most 256 volumes with opaque IDs, filesystem, capacity numbers, read-only flag and kind. Network and removable volumes are excluded by default, mount paths require a local policy opt-in, and there are no file names, no traversal and no mounting. |
| `network.interfaces` | Read-only | Lists at most 128 of the machine's own network interfaces with opaque IDs, name, kind, state, canonical IP addresses, default gateways, configured DNS servers, MTU and byte counters. MAC addresses are off by default and require a raised local data ceiling; there is no scan, capture, ARP/route table, connection list, active DNS or shell. |
| `service.list` | Read-only | Lists services by bare name with normalised state, start mode and native state token, filtered by state and paginated (at most 10000 collected). systemd `.service` units on Linux, `SERVICE_WIN32` services on Windows; no unit is ever started or stopped and no command line, account, environment, dependency, description or display name is read. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `service.status` | Read-only | Reports one named service's state, start mode, native state, main PID, exit code and (Linux only) state-entry time, with pinned per-state null rules; a missing service is a successful `service: null` result. Same sources and limits as `service.list`. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `process.list` | Read-only | Lists the process table (pid, parent, base name, state, start time, resident/virtual bytes, cumulative CPU counter) in three pinned sort orders with cursor pagination. Sensitive-data classification: refused by default policies, and owner names and command lines each need a separate local opt-in on top of the request. No process is ever signalled and no path, environment, connection, module or numeric owner identifier is read. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `software.inventory` | Read-only | Lists machine-wide registered software (both Windows registry views; installed dpkg packages on Linux) deduplicated and paginated. Sensitive-data classification: refused by default policies, install paths need a separate local opt-in, and RPM databases are reported unavailable rather than read without a standard-library reader. No uninstall commands, product codes, subkey names or maintainer addresses are read. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `updates.pending` | Read-only | Reports updates the machine already knows are pending (offline Windows Update search; apt candidates strictly newer than dpkg-installed versions by Debian comparison), with category/severity, cache age and reboot state. Operational classification with no gated fields; dnf is honestly unavailable (no standard-library rpmdb reader) and apt pending means cache-state pending, not installability. Nothing is refreshed, downloaded or installed. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `security.posture` | Read-only | Reports seven protection checks (firewall, realtime, antivirus, disk encryption, Secure Boot, TPM, pending reboot) plus a local administrator count, each mapped only from stated native evidence with `unknown` preferred over false certainty. Sensitive-data classification: refused by default policies; product strings are suppressible per job. No rule, name, key or identifier is ever read into the result. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `certificates.inventory` | Read-only | Lists certificates from the machine, trust and system stores (Linux: trust bundle and system directory, with the machine store reported not supported; Windows: the three LocalMachine stores) with fingerprint, subject, issuer, serial, validity window, extended-key-usage mapping and private-key presence, ordered soonest-expiring first and paginated. Sensitive-data classification: refused by default policies. The agent's own identity certificate is silently excluded and key material is never read; on Linux private-key presence is honestly reported unavailable. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `session.list` | Read-only | Lists signed-in sessions with kind, state and start time, plus total/active/locked/disconnected/remote counts (Linux: logind session files with a utmp fallback; Windows: Terminal Services enumeration). Sensitive-data classification: refused by default policies, and user identity needs a separate local policy opt-in on top of the request and is never read without it. No session is created, locked or ended, and source addresses and client names are never queried. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `logs.query` | Read-only | Returns one bounded, paginated page of log metadata (timestamp, level, event ID, provider) from enumerated OS sources only (Windows Event Log channels; Linux syslog/auth file tails), under a local source allowlist. Sensitive-data classification: refused by default policies, and message text needs a second local opt-in on top of the request — with no redaction promised or performed. The journal is not read in version 1 and unreadable sources degrade to honest partials, never elevation. Proven against fake Linux/Windows backends in CI; installed-system proof is deferred to phase 4C. |
| `service.start` | Sensitive | Starts one named service as a long operation (per-service lock, 120-second backend deadline, no force-kill path), only when the signed catalogue declares it, local policy allowlists the exact service (shared with restart/stop) and it is not on the compiled critical-service denylist, a fresh single-use operator authorisation binds it, and the helper independently re-verifies it. Terminal detail says whether it started, was already running, was masked/disabled, was not found, was denied by the OS, timed out unproven, or failed to start. |
| `service.stop` | Sensitive | Stops one named service as a long operation under the same four walls and denylist as `service.start`. A service that ignores stop ends terminal `outcome_unknown`, never killed. |
| `system.reboot` | Sensitive | Schedules one machine reboot at admission time plus a bounded delay (60 seconds to 7 days, defaults materialised), only inside a local maintenance window, under the signed catalogue, policy delay ceiling, singleton lock and a fresh operator authorisation; the helper initiates only on the agent's window-confirmed re-presentation (stopping the agent vetoes it), and a changed boot identity proves the reboot after return. Default policy refuses it: no window exists until an administrator writes one. |
| `system.reboot_cancel` | Operate | Cancels one scheduled reboot by operation identifier — the single operate command with helper access, because it only withdraws an already-authorised, not-yet-executed reboot. Unknown or non-scheduled operations are refused; cancellation racing initiation has exactly one winner on the helper. |
| `process.terminate` | Sensitive | Terminates exactly one process instance identified by PID, base name and start second (plus native session when supplied), gracefully first and forcibly only under triple authorisation, as a long operation through the privileged helper. Only when the signed catalogue declares it, local policy allowlists the exact name (and allows force for forced requests) at sensitive-data level, a fresh operator authorisation binds the identity, the agent pre-check and the helper re-verify the identity, and the helper allowlist agrees. Critical processes (kernel threads, core system hosts, Sealrun's own chains) always refuse. On real Linux the start time is currently unverifiable, so every real Linux admission refuses without signalling; see [`docs/command-contracts.md`](docs/command-contracts.md). |

Declarative local checks and signed outbound events (phase 4A):
in managed mode the agent also evaluates catalogue-declared
checks from nine compiled types on a bounded local schedule and
delivers signed transition events over mTLS — but only for types
the local administrator listed in policy (the default is none),
only after the server opts in, and never with free text, scripts,
or any action on the machine. Proven against fake collectors and
a fake server in CI; installed-system proof is deferred to
phase 4C. See [`docs/local-checks-events.md`](docs/local-checks-events.md).

Packaging exists for both platforms: Linux `.deb`, `.rpm` and
tarball artefacts (amd64/arm64) with systemd units and a narrow
polkit rule, and Windows MSI installers (amd64/arm64, currently
unsigned — signing is deferred) with dedicated services and ACLs.

And the honest boundaries:

- **Not production-ready yet.** The proof table below names its live-system residuals plainly; do not round an approximation up to a proof.
- **No central server product.** Sealrun is an open protocol plus this agent. The only server in the repository is a test-only reference fixture used by the end-to-end tests — proof that an independent peer can speak the protocol, not a product to deploy.
- **No macOS yet.** Windows and Linux only, for now.

## What is not proven yet

These were accepted as named approximations at the phase 3 exit, and
they stay open until proven on booted, representative systems:

- the full systemd PID 1 hardening profile running on a live system;
- polkit actually granting (and denying) correctly on a live system;
- a real arm64 MSI installation;
- packaged `service.restart` and update rollback working under real
  systemd or Windows Service Control Manager supervision.

Everything else in the table below is proven in CI on both operating
systems. A deployment may call itself production-ready only when its
rows are green *and* the organisation operating it accepts or locally
discharges these residuals — typically by proving the packaged
services on representative booted hosts before any fleet rollout.

## How Sealrun compares

Many remote-management agents are, at heart, a remote shell attached
to a management console: scripts and commands flow downhill from the
server, and whoever controls the server controls every endpoint. They
are flexible precisely because they trust deeply. Sealrun makes the
opposite trade. There is no shell to send, no script to run, and no
way for the server to widen what a machine may do — only compiled-in
commands, a signed manifest, a local veto, and, for sensitive work, a
second signature from a human operator who never touches the server.
It can do fewer things on day one, which is exactly the point: every
thing it *can* do was decided deliberately, in advance, on the
machine itself.

## Roadmap

Phases 0–3 are complete. Phase 4 — RMM-style commands for inventory
and monitoring, controlled actions, and approved patch installation —
is designed and filed as issues #58–#76. It has started with the
[command contracts](docs/command-contracts.md); no new command ships
yet.
macOS support comes later still. The full plan, phase by phase, is in
the [roadmap](docs/ROADMAP.md).

## Quickstart

Build from source with the Go version recorded in
[`go.mod`](go.mod) (currently Go 1.27.5). Sealrun uses only the Go
standard library plus `gopkg.in/yaml.v3`, and builds with
`CGO_ENABLED=0`:

```bash
CGO_ENABLED=0 go build -trimpath -o sealrun ./agent/cmd/sealrun
CGO_ENABLED=0 go build -trimpath -o sealrun-helper ./agent/cmd/sealrun-helper
./sealrun --help
./sealrun --version
```

That binary can already prove the standalone trust chain — but
honestly, `sealrun run system.info` needs a signed catalogue, a trust
directory and a local policy provisioned by a local administrator,
and refuses to run (fail-closed, audited) without them. The manual
recipe is in [`docs/system-info.md`](docs/system-info.md); agent
configuration and machine identity are documented in
[`docs/configuration.md`](docs/configuration.md).

Managed mode needs a compatible server, and this repository does not
ship one — so enrolment and `serve` are pointed at *your* server (or
any independent implementation of the open protocol):

1. Validate configuration and create the machine identity locally:
   `sealrun config validate` and `sealrun identity init`.
2. Enrol once, foreground, with a single-use token issued by the
   server operator and the enrolment CA fingerprint provisioned out
   of band: `sealrun enrol --token-file <token-file>`. See
   [`docs/enrolment.md`](docs/enrolment.md).
3. Run in the foreground with `sealrun serve`, or under your service
   manager. It heartbeats over mTLS, synchronises the signed
   catalogue, polls for signed jobs, executes each verified job
   exactly once, and transmits signed results. There is no inbound
   listener to configure or firewall. See
   [`docs/transport.md`](docs/transport.md) and the operator
   [`docs/runbook.md`](docs/runbook.md) for the packaged deployment.

Day-to-day local checks are read-only and offline: `sealrun audit
verify` checks the hash chain, and `sealrun update status` reports
the local update state. `sealrun --help` lists every subcommand.

## Build and test

From the repository root:

```bash
gofmt -l .
go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./... -count=1
go list -m all
```

CI runs the same checks on Linux and Windows (plus cross-compilation
for linux/windows × amd64/arm64), race tests on the
concurrency-sensitive packages, bounded fuzz campaigns, and the
Linux package and Windows MSI smoke jobs.

### Vulnerability and static analysis gates

CI also runs two pinned gates on every pull request and weekly:

- `govulncheck` v1.11.0 — fails on any reachable vulnerability.
- `staticcheck` 2026.2.2 — fails on any finding (check set pinned in
  `staticcheck.conf`).

The pins live at the top of `.github/workflows/ci.yml`; the tools are
installed outside the module (`go install <pkg>@<pin>`) and never
enter `go.mod`. Run them locally with the same pins:

```bash
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/govulncheck" ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/govulncheck" ./...
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/staticcheck" ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$(go env GOPATH)/bin/staticcheck" ./...
```

Tool bumps are manual, in dedicated small pull requests — confirm a
stable release compatible with the Go version in `go.mod`, bump the
pin, and fix what it flags. Never weaken a gate to get green.

## Command reference

`sealrun --help` is the authoritative grammar. In short:

| Subcommand | What it does |
|---|---|
| `sealrun run <command-id>` | Execute one catalogued command standalone (`system.info`). Requires a signed catalogue, trust directory and local policy; fail-closed. |
| `sealrun config validate` | Validate `config.yaml` and print a one-line JSON summary. |
| `sealrun identity init` / `identity show` | Create the machine identity, or print its public summary. The private key is never printed. |
| `sealrun enrol --token-file PATH` (or `--token-stdin`) | Enrol once with a compatible server over fingerprint-pinned TLS; the token is sent once and never stored. |
| `sealrun serve` | Foreground managed mode: heartbeat, catalogue synchronisation, job polling and execution, signed result transmission. No inbound listener. |
| `sealrun audit verify` / `audit export --output PATH` | Verify the audit hash chain read-only, or export a signed bundle. |
| `sealrun update check` / `update status` | Check for a signed update (manual approval by default) or report the local update state. |
| `sealrun update export-revocation-mirror --output PATH` | Write the helper update-revocation mirror for the administrator ceremony. |

Sensitive dispatch (`service.restart`) happens only inside managed
`serve`, through the privileged helper — the unprivileged agent
process never restarts a service itself.

## Documentation

- [`docs/system-info.md`](docs/system-info.md) — the standalone `run` pipeline, result envelope and `system.info` fields.
- [`docs/configuration.md`](docs/configuration.md) — agent configuration (`config.yaml`) and machine identity.
- [`docs/enrolment.md`](docs/enrolment.md) — the enrolment client: fingerprint-pinned TLS, token handling and stored artefacts.
- [`docs/transport.md`](docs/transport.md) — the mTLS transport behind `sealrun serve`: heartbeat, catalogue sync, job polling and result transmission.
- [`docs/catalogue-sync.md`](docs/catalogue-sync.md) — signed catalogue synchronisation: conditional fetch, verification, atomic installation and last-good retention.
- [`docs/job-verification.md`](docs/job-verification.md) — signed job envelope verification and the job pipeline.
- [`docs/job-state.md`](docs/job-state.md) — persistent job state and anti-replay: exactly-once execution across crashes and redeliveries.
- [`docs/result-transmission.md`](docs/result-transmission.md) — signed results, the durable offline queue and acknowledgement handling.
- [`docs/operator-authorisation.md`](docs/operator-authorisation.md) — operator authorisations: DSSE format, binding to machine/job/parameters, replay store and the closed reason-code registry.
- [`docs/privileged-helper.md`](docs/privileged-helper.md) — the `sealrun-helper` binary, typed IPC, peer authentication and independent re-verification.
- [`docs/sensitive-commands.md`](docs/sensitive-commands.md) — `service.restart` end to end: the four cumulative conditions, both allowlists and crash semantics.
- [`docs/certificates-sessions.md`](docs/certificates-sessions.md) — `certificates.inventory` and `session.list`: store/session evidence, identity exclusion and opt-in, mappings and bounds.
- [`docs/logs-query.md`](docs/logs-query.md) — `logs.query`: enumerated log sources, metadata-first bounds, message double opt-in with no redaction, cursor semantics and partial-result guidance.
- [`docs/local-checks-events.md`](docs/local-checks-events.md) — declarative local checks and signed outbound events: the nine check types, policy enablement, the state machine, event/delivery/acknowledgement contract, queue bounds and corruption recovery.
- [`docs/linux-packaging.md`](docs/linux-packaging.md) — `.deb` / `.rpm` / tarball packaging, systemd units, accounts, permissions and the polkit rule.
- [`docs/windows-packaging.md`](docs/windows-packaging.md) — unsigned MSI packaging, services, ACLs and upgrade/uninstall semantics.
- [`docs/key-rotation.md`](docs/key-rotation.md) — certificate renewal and trust-anchor rotation.
- [`docs/revocation.md`](docs/revocation.md) — signed revocation lists, staleness bounds and recovery paths.
- [`docs/audit-log.md`](docs/audit-log.md) — the hash-chained audit log, signed checkpoints, verifier and export bundles.
- [`docs/update.md`](docs/update.md) — signed updates: local policy, manual approval, helper installation and rollback. Format: [`docs/update-manifest.md`](docs/update-manifest.md).
- [`docs/policy.md`](docs/policy.md) — the local policy file: modes, allowlists and limits.
- [`docs/runbook.md`](docs/runbook.md) — the operator runbook: install, provision, enrol, operate, approve updates, recover, uninstall.
- [`docs/key-ceremony.md`](docs/key-ceremony.md) — generating and guarding every trust root, offline.
- [`docs/incident-playbooks.md`](docs/incident-playbooks.md) — what to do when a server, key or anchor is compromised.
- [`spec/protocol/README.md`](spec/protocol/README.md) — protocol v1 specification: OpenAPI, JSON Schemas, conformance vectors and examples. Catalogue format: [`spec/catalogue/README.md`](spec/catalogue/README.md).
- [Roadmap and detailed plan](docs/ROADMAP.md) — phases, objectives and acceptance criteria.
- [Threat model](docs/THREAT_MODEL.md) — the security promise, attackers, assumptions and accepted residual powers.
- Architecture Decision Records: [0001](docs/adr/0001-catalogue-authorisation-manifest.md) · [0002](docs/adr/0002-separate-trust-roots.md) · [0003](docs/adr/0003-privilege-model.md) · [0004](docs/adr/0004-v0-1-scope.md) · [0005](docs/adr/0005-apache-2-0-licence.md) · [0006](docs/adr/0006-software-deployment-trust-model.md)
- [Security policy](SECURITY.md) — how to report a vulnerability responsibly.

## Contributing

Sealrun is built in the open, one deliberately small, tested step at
a time — and contributions are welcome. If you are touching anything
near trust, start with the [threat model](docs/THREAT_MODEL.md) and
the [ADRs](docs/adr/0001-catalogue-authorisation-manifest.md): those
documents are the contract the code is held to, and a change that
weakens the promise needs to argue its case there first. Found a
vulnerability? Please follow [`SECURITY.md`](SECURITY.md) and report
privately — never in a public issue.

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
| Long-operation contract (4B.1): operation state machine, admission steps 20c–24, policy v3 with maintenance windows, signed updates channel with strict acknowledgement, helper registration framework and crash recovery, proven end to end with fake long operations and a fake helper backend | `TestLongOperationPipelineVectors`, `TestPolicyV3Vectors`, `TestFutureContractsVectors` | Linux, Windows CI | Proven at contract level in CI; no business command ships in 4B.1 — installed-system proofs for service control, reboot return, process termination and update installation are deferred to 4B.2–4B.4 and phase 4C |
| Service control (4B.2): `service.start`/`service.stop` admitted as long operations through catalogue, shared `sensitive_services`, compiled denylist and fresh authorisation, restart conflict before consumption (`operation_conflict`), prior-state outcome table with one control call normally (bounded honesty after a helper restart: a waiting-state record settled opposite may receive one further call within the deadline; dispatching-phase records never re-dispatch) and no force-kill path, helper-side denylist and allowlist re-verification | `TestServiceControlPipeline`, `TestServiceControlPriorStateTable`, `TestServiceDeniedTable`, `TestHelperServiceControlDenylistAndAllowlist` | Linux, Windows CI | Proven against fake systemd/SCM drivers in CI; starting and stopping installed services under real polkit/SCM grants is deferred to phase 4C.2 |
| Scheduled reboot and cancellation (4B.2): window-gated admission with materialised delay defaults, presentation-driven initiation after agent window confirmation (agent-stop veto), boot-identity proof transitions, and `system.reboot_cancel` mapping (`operation_not_found`, `operation_not_cancellable`, `maintenance_window_closed`) with the initiation race serialised helper-side in both orders | `TestRebootPresentationDrivenInitiation`, `TestHelperRebootCancelRaceOrders`, `TestBootProofDetails`, `TestRebootCancelOutcomes`, `TestServiceControlPipeline` | Linux, Windows CI | Proven against fake initiators, drivers and clocks in CI; a real scheduled reboot, its cancellation and boot proof across a real reboot are deferred to phase 4C.2 |
| Process termination (4B.3): identity-bound sensitive long operation — step-12b grammar/allowlist/force gates, step-20g agent identity pre-check after the gate (lock and channel beat identity; refusals consume no authorisation), helper re-verification with `allowed_processes`/`allow_force_terminate`, compiled critical lists on both sides, per-presentation graceful-then-one-forced mechanics with PID-reuse races, merged outcome mapping and recovery | `TestProcessTerminatePipeline`, `TestTerminateRegistrationTable`, `TestTerminateGracefulWaitSequences`, `TestHelperTerminateAllowlistMatrix`, `TestHelperTerminateIdentityMismatchCrossesWire`, `TestLinuxCheckerClassification` | Linux, Windows CI | Proven against fake drivers, stat roots and clocks in CI; terminating real processes under the packaged identities (including Linux tick-rate adoption, other users' processes, Windows session/window behaviour) is deferred to phase 4C.2 |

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
