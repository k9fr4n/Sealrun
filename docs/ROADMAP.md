# Sealrun Roadmap and Plan

> **Status: phases 0–3 are complete and phase 4A is complete; phase 4B
> has started with the long-operation contract (4B.1: operation
> state, updates channel, policy v3, helper framework) — no new
> business command ships yet; service control/reboot, process
> termination and updates installation follow in 4B.2–4B.4.** The
> threat model and the
> architecture decisions underpinning the project's security are
> documented in
> [docs/THREAT_MODEL.md](THREAT_MODEL.md) and the ADRs
> [0001](adr/0001-catalogue-authorisation-manifest.md),
> [0002](adr/0002-separate-trust-roots.md),
> [0003](adr/0003-privilege-model.md),
> [0004](adr/0004-v0-1-scope.md),
> [0005](adr/0005-apache-2-0-licence.md) and
> [0006](adr/0006-software-deployment-trust-model.md).
> Vulnerability reporting: [SECURITY.md](../SECURITY.md).

# 1. Project presentation

## 1.1 Objective

Develop a lightweight, cross-platform, open-source agent for collecting system information and executing operations on remote machines.

The agent must be installable on:

- Windows Server and Windows Desktop.
- Linux (Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux, etc.).
- macOS (future evolution).

It must work independently of any centralised management solution.

The server and the agent communicate through an open, documented and versioned protocol.

## 1.2 Fundamental principles

1. **Minimalist agent**: no business logic in the agent.
2. **Independence**: the agent does not depend on any particular backoffice.
3. **Interoperability**: a public protocol allowing alternative servers to be developed.
4. **Native security**: no remote command must be executable without validation of the trust rules.
5. **Extensibility**: features evolve mainly on the server side.
6. **Cross-platform**: common behaviour, implementations adapted to each OS.
7. **Interchangeable transport**: HTTPS as standard, but other mechanisms may be used.
8. **Low consumption**: minimal memory, CPU and storage footprint.

# 2. General architecture

The agent is an autonomous component made up of four building blocks.

- Transport: communication with a server or another system.
- Trust Engine: verification of signatures, identities and authorisations.
- Policy Engine: application of local restrictions.
- Execution Engine: execution of authorised operations.

Logical architecture:

Transport → Trust Engine → Policy Engine → Execution Engine

Results follow the reverse path.

The agent does not know about backoffice pages, widgets, dashboards or the server's business rules.

# 3. Technologies

## 3.1 Language

Go is the reference language.

Rationale:

- Native compilation for Windows/Linux.
- Distribution as a standalone binary.
- Low resource consumption.
- Standard cryptographic libraries.
- Native concurrency management.
- Easy cross-compilation.

## 3.2 Distribution

One binary per platform and architecture:

- Windows AMD64 / ARM64.
- Linux AMD64 / ARM64.
- macOS ARM64 / AMD64 (evolution).

No mandatory external runtime dependency.

## 3.3 Installation

Windows:

- Installation as a Windows service.
- Configuration in ProgramData.
- Dedicated service account.
- Support for clean uninstallation.

Linux:

- Installation as a systemd service.
- Dedicated system account.
- Configuration in /etc.
- Persistent data in /var/lib.
- Logs via journald.

Installation must not require any inbound port.

# 4. Communication and protocol

## 4.1 Reference protocol

The protocol must be independent of the implementation.

Selected standards:

| Function | Standard |
|---|---|
| Transport | HTTPS |
| Format | JSON |
| API description | OpenAPI |
| Machine authentication | mTLS |
| Signature | DSSE / Ed25519 envelope (ADR 0002) |
| Data validation | JSON Schema |
| Identifiers | UUID |
| Timestamping | RFC 3339 |

The protocol specification must be published in an independent repository.

## 4.2 Standard communication mode

The agent exclusively initiates connections.

Operation:

1. Outbound HTTPS connection.
2. Client certificate authentication.
3. Heartbeat sending.
4. Retrieval of available operations.
5. Cryptographic verification.
6. Local policy verification.
7. Execution.
8. Transmission of results.

No inbound port is required on the managed machine.

## 4.3 Alternative transports

The architecture must allow, at a later stage:

- Direct HTTPS.
- HTTPS proxy.
- Intermediate relay.
- Offline mode via signed files.
- Serverless CLI mode.

The transport must never be considered a source of trust.

# 5. Identity and enrolment

## 5.1 Machine identity

Each installation has a unique identity.

The agent generates locally:

- A machine identifier.
- A cryptographic key pair.
- A certificate request.

The private key never leaves the machine.

## 5.2 Enrolment

Initial process:

1. The administrator generates an enrolment token.
2. The token is passed to the agent.
3. The agent generates its key pair.
4. The agent presents its certificate request.
5. The server validates the token.
6. The server issues a machine certificate.
7. The token becomes unusable.

The token must be:

- Single-use.
- Limited in lifetime.
- Revocable.
- Associated with an enrolment policy.

## 5.3 Certificate lifecycle

Plan for:

- Automatic renewal.
- Certificate rotation.
- Revocation.
- Expiry.
- Handling of compromised certificates.

The agent must refuse any communication with an untrusted server.

# 6. Trust model and security

Security is a fundamental requirement.

The principle is as follows:

**A compromised server must not be able to invent a new command and have it executed on the machines.**

The exact promise, the attackers considered and the residual powers accepted for a compromised server (triggering authorised read-only commands, exfiltration of the corresponding inventory, denial of service by saturation — bounded by local policy, quotas and a local rate limit) are defined in the [threat model](THREAT_MODEL.md).

The trust roots are **separate** (ADR 0002): distinct keys for the catalogue, operator authorisation, binary updates and the enrolment CA. No private signing key resides on the operational server. Compromising one root does not compromise the others.

## 6.1 Signed command catalogue

Authorised commands are declared in an independent catalogue. The catalogue is an **authorisation manifest**, not a code deployment mechanism (ADR 0001): command implementations are compiled into the agent binary, and the catalogue never contains a script or an execution definition. A command must be both present in the binary and declared in the catalogue in order to execute.

Example:

```yaml
version: 1

commands:
  - id: system.info
    platforms:
      - windows
      - linux
    mode: read-only
    timeout: 30s

  - id: storage.volumes
    platforms:
      - windows
      - linux
    mode: read-only
    timeout: 30s
```

Each command has:

- A unique identifier.
- A list of compatible platforms.
- A risk level.
- A parameter schema.
- A maximum execution duration.

The complete catalogue is signed with a trusted private key kept off the operational server.

The agent embeds the authorised public keys.

It must verify:

- The signature (DSSE / Ed25519 envelope, ADR 0002).
- The catalogue version.
- The integrity of the content.
- Platform compatibility.
- Absence of rollback: the last accepted version is persisted locally and any lower version is rejected, even if correctly signed.

## 6.2 Authorised execution

The server never transmits an arbitrary script in standard remote mode.

It transmits only:

- The command identifier.
- The parameters.
- The operation identifier.
- The expiry.
- The nonce.
- The required signature.

Parameters are validated with JSON Schema and must never be concatenated into a command line or a script. Native executors are preferred; PowerShell, when unavoidable, receives only typed and validated parameters, never free text from the server.

## 6.3 Local policy

The administrator must be able to define a policy independent of the server.

Example:

```yaml
mode: read-only

execution:
  max_parallel_jobs: 2
  default_timeout: 30s
  max_timeout: 300s
  max_output_size: 10MB

trust:
  trusted_signers:
    - ops-team
    - monitoring

  permissions:
    ops-team:
      - "system.*"
      - "storage.*"
    monitoring:
      - "system.*"
      - "storage.*"

run_as: agent-service
```

Modes:

- read-only: collection and consultation only.
- operate: operations authorised according to signatures and permissions.

The local policy cannot be modified by a simple remote command.

## 6.4 Protection of sensitive operations

Operations that modify the state of the machine require additional authorisation.

Examples:

- Restart.
- Shutdown.
- Starting or stopping services.
- Configuration changes.
- Installing or removing software.

Authorisation must be signed by an authorised operator and bound to:

- The target machine.
- The command.
- Its parameters.
- An expiry.
- A unique nonce.

A catalogue signature alone does not constitute an execution authorisation.

## 6.5 Protection of execution

The agent must:

- Run under a dedicated non-privileged account, never SYSTEM/root (ADR 0003).
- Delegate operations requiring privileges to a minimal, separate privileged helper, which receives only typed and validated requests, never a free command.
- Apply a timeout to every execution.
- Limit resource consumption.
- Limit stdout/stderr output.
- Prevent unauthorised concurrent executions.
- Log every operation locally.
- Never expose secrets in logs.

Operations requiring elevated privileges must be explicitly configured.

# 7. Execution Engine

## 7.1 Principle

The execution engine provides a common interface across platforms.

Each command has an OS-specific implementation.

Example:

| Logical command | Windows | Linux |
|---|---|---|
| system.info | Native APIs | /proc, uname |
| storage.volumes | Native APIs | /proc, statfs |
| services.list | Native APIs (SCM) | systemd (D-Bus) |
| network.interfaces | Native APIs (GetAdaptersAddresses) | Native APIs (net.Interfaces, sysfs, /proc) |
| processes.list | Native APIs | /proc |

Implementations are compiled into the binary (ADR 0001) and favour native APIs; PowerShell or the shell are used only as a last resort, with typed and validated parameters, without concatenation.

The server must not need to know about implementation differences.

## 7.2 Executors

Plan for an extensible architecture, internal to the binary:

- NativeExecutor (default).
- PowerShellExecutor (last resort, typed parameters only).

There is no generic shell executor: no catalogue command may translate into a free command line. Native commands are preferred whenever this limits dependencies and risks.

## 7.3 Parameters

Each command defines:

- Mandatory parameters.
- Optional parameters.
- Types.
- Allowed values.
- Limits.
- Default values.

Parameters are validated before execution.

## 7.4 Results

Each execution returns a structured result:

```json
{
  "job_id": "uuid",
  "status": "success",
  "exit_code": 0,
  "started_at": "2026-12-28T10:00:00Z",
  "finished_at": "2026-12-28T10:00:02Z",
  "stdout": "...",
  "stderr": "",
  "data": {},
  "agent_version": "1.0.0"
}
```

Possible statuses:

- pending
- running
- success
- failed
- timeout
- cancelled
- rejected

Structured data is preferred over raw text analysis.

# 8. Inventory and capabilities

The agent must expose a baseline inventory independent of the command catalogue.

## 8.1 System information

- Machine name.
- Domain name or hostname.
- OS and version.
- Architecture.
- Kernel version.
- Agent version.
- Uptime.
- Boot time.

## 8.2 Resources

- CPU.
- Memory.
- Disks.
- Volumes.
- Network interfaces.
- IP addresses.

## 8.3 Capabilities

The agent announces its capabilities to the server.

Example:

```json
{
  "protocol_version": "1.0",
  "agent_version": "1.0.0",
  "platform": "windows",
  "architecture": "amd64",
  "capabilities": [
    "inventory.system",
    "inventory.storage",
    "inventory.network",
    "executor.powershell",
    "executor.native"
  ]
}
```

The server adapts its behaviour to the announced capabilities.

Adding a capability must preserve compatibility with previous versions.

# 9. Job management

## 9.1 Lifecycle

A job has a unique identifier and a deterministic lifecycle.

1. Reception.
2. Signature verification.
3. Target verification.
4. Expiry and nonce verification.
5. Local policy verification.
6. Parameter validation.
7. Execution.
8. Result collection.
9. Transmission to the server.

## 9.2 Execution

Plan for:

- Configurable timeout.
- Cancellation.
- Concurrency limit.
- Result size limit.
- Error handling.
- Child process handling.
- Protection against duplicates and replay.

The agent persists the state of jobs and processed nonces (received, running, completed, rejected) so as to survive a crash or a reconnection. A job that has already completed is never re-executed: its retransmission returns the known result or an explicit rejection. A job interrupted by a crash is marked as such; resuming it requires new authorisation for sensitive operations. Expiry is defence in depth; the principal protection is this persistent state.

## 9.3 Logs

Every operation must be logged locally:

- Job ID.
- Command ID.
- Signer identity.
- Date.
- Non-sensitive parameters.
- Result.
- Return code.
- Duration.
- Possible rejection reason.

Logs must be protected against unauthorised modification.

# 10. Operating modes

The agent must not depend on a central server.

## Mode 1: Managed

Standard mode.

The agent is connected to a server and retrieves jobs via HTTPS.

## Mode 2: Standalone

Local execution on the command line.

Example:

```bash
sealrun run system.info
sealrun run storage.volumes
sealrun inventory
sealrun capabilities
```

The same catalogues and trust rules are used.

## Mode 3: Offline

Execution from signed files.

The administrator can:

- Provide a signed job.
- Execute the job locally.
- Export the results.
- Import the results onto a server at a later point.

No network connection is mandatory.

## Mode 4: Relay

Communication via an intermediate relay or proxy.

The relay has no signing authority and cannot fabricate commands.

# 11. Configuration

External YAML configuration.

Default locations:

Windows:
`C:\ProgramData\Sealrun\config.yaml`

Linux:
`/etc/sealrun/config.yaml`

Example:

```yaml
agent:
  id: auto
  name: auto

server:
  url: https://agent.example.net
  transport: https

identity:
  certificate: identity/client.crt
  private_key: identity/client.key
  ca_bundle: identity/ca.crt

catalogue:
  path: catalog.json
  signature: catalog.json.sig
  public_keys: trust/

execution:
  mode: read-only
  max_parallel_jobs: 2
  default_timeout: 30s

logging:
  level: info
  max_size: 50MB
  retention: 30d
```

Sensitive paths and parameters must be configurable without recompilation.

# 12. Updates

The agent must be updatable independently of the server.

Plan for:

- Signed binary.
- Cryptographic verification before installation.
- Version verification.
- Downgrade protection.
- Controlled installation.
- Ability to revert to a previously approved version.
- Logging of the update.

An update must never be accepted solely because it comes from the connected server.

# 13. Observability

The agent must expose information allowing the server to know its state.

- Last heartbeat.
- Connection state.
- Version.
- Uptime.
- Number of jobs executed.
- Number of jobs rejected.
- Communication errors.
- Last catalogue synchronisation.

The heartbeat must be configurable, with a backoff mechanism in case the server is unavailable.

# 14. Compatibility and interoperability

The protocol specification must be published independently of the Go implementation.

The repository must contain:

- Protocol documentation.
- JSON schemas.
- OpenAPI specification.
- Examples of requests and responses.
- Catalogue examples.
- Signature examples.
- Conformance test suites.
- Version compatibility matrix.

A developer must be able to create a compatible agent in another language without reusing the Go code.

Protocol compatibility must be distinct from capability compatibility.

# 15. Repository organisation

```text
sealrun/
├── spec/
│   ├── protocol/
│   ├── schemas/
│   ├── openapi/
│   ├── catalog/
│   └── examples/
│
├── agent/
│   ├── cmd/
│   ├── internal/
│   │   ├── transport/
│   │   ├── identity/
│   │   ├── trust/
│   │   ├── policy/
│   │   ├── executor/
│   │   ├── inventory/
│   │   ├── jobs/
│   │   └── logging/
│   └── platforms/
│       ├── windows/
│       └── linux/
│
├── reference-server/
├── conformance/
├── packaging/
├── docs/
└── README.md
```

# 16. Roadmap

## Phase 0 — Threat model and architecture decisions

**Status: complete.**

- [Threat model](THREAT_MODEL.md): precise promise, attackers, accepted residual powers.
- ADRs 0001 to 0005: catalogue as manifest, separate trust roots, privilege model, v0.1 scope, licence.

Objective: freeze the security decisions before writing the code they constrain.

## Phase 1 — v0.1: standalone vertical slice

**Status: complete.**

- Go binary for Windows and Linux, CI on both platforms.
- A single command, `system.info`, implemented natively.
- Verified signed catalogue (DSSE / Ed25519), persistent anti-rollback.
- Read-only local policy.
- Structured JSON result, local audit log.
- Mandatory negative tests: tampered catalogue, unknown key, downgraded catalogue, command absent from the catalogue, command forbidden by local policy, parameters outside the schema.

Objective: prove the trust chain end to end, without a server (ADR 0004). Out of scope for v0.1: enrolment, mTLS, server, updates, relay/offline, service packaging.

## Phase 2 — Protocol and communication

**Status: complete.** Implemented for configuration, machine
identity, enrolment, mTLS heartbeat, catalogue synchronisation, job
verification, persistent job state and signed result transmission,
and proven end-to-end against a hostile-capable, test-only reference
server.

- OpenAPI definition.
- Enrolment.
- Machine identity.
- mTLS.
- Heartbeat.
- Job retrieval.
- Result transmission.
- Anti-replay protection.

Objective: connect an agent to any compatible server.

## Phase 3 — Advanced security and production

**Status: complete.** The exit proof is the production-status table
in [`../README.md`](../README.md); its named live-system residuals
(full systemd PID 1 hardening on a live system, live polkit grants,
real arm64 MSI installation, and packaged `service.restart` and
update rollback under real supervision) remain open as stated there.

- Minimal privileged helper (ADR 0003) and first sensitive command: `service.restart`, dispatched in managed mode only when the signed catalogue, `operate`-mode local policy with its exact `sensitive_services` allowlist, a fresh single-use operator authorisation, and the helper's own allowlist and re-verification all agree.
- Windows and Linux service packaging, non-privileged account: Linux `.deb`/`.rpm`/tarball with systemd and polkit; Windows unsigned MSI (signing deferred) with pinned services and ACLs.
- Operator-signed authorisations (issue #39): DSSE envelope/payload, canonical parameter digest, local operator anchors, replay store, capability hint, 46-code registry — verified by the agent and re-verified independently by the helper.
- Privileged helper and typed IPC (issue #40): separate `sealrun-helper` binary, length-prefixed strict-JSON IPC with peer authentication on both platforms, independent authorisation re-verification, helper allowlist/replay/audit state and the agent-side client library.
- Rotation and revocation: certificate renewal, trust-anchor rotation, and signed revocation lists with staleness bounds.
- Key management: per-root generation, custody and ceremony procedures (see the [key ceremony](key-ceremony.md)).
- Log protection: hash-chained audit log with signed checkpoints, verifier and signed export bundles.
- Signed update: update-root manifests verified by agent and helper, manual approval by default, helper-only installation with health-checked rollback to the retained pair.
- Security tests: compromised-server, stolen-key, revocation, update, tamper and corrupt-state suites, plus fuzz campaigns and vulnerability/static-analysis gates in CI.

Objective: make the deployment suitable for production environments.
That objective is met at the level the production-status table
claims — with the live-system residuals it names, not beyond them.

## Phase 4 — RMM commands and extensibility

**Status: in progress.** The capability and command contracts (#58,
[command contracts](command-contracts.md)) are in place, and the
phase 4A commands plus the 4B.1–4B.4 controlled actions have
shipped. Software deployment is **designed, not implemented**:
the frozen design
([software deployment design](design/software-deployment.md),
[ADR 0006](adr/0006-software-deployment-trust-model.md)) adds no
command, capability, policy field, helper operation or reason
code, and implementation remains gated on the design's
go/no-go criteria (native invocation and publisher
verification proven per installer type, detection sufficiency
— rpm is no-go in v1 — and the maintainer's written acceptance
of the residual powers). The filed scope is issues #58–#76:

- Phase 4a — inventory and monitoring commands (system resources,
  storage, network, services, processes, software, pending updates,
  security posture, certificates/sessions, bounded log queries,
  declarative local checks) on a capability and command-contract
  foundation.
- Phase 4b — controlled actions: service control and machine reboot,
  process termination, and approved patch installation, plus a
  design-only software deployment contract.
- Phase 4c — security hardening and hostile tests for the new
  commands, installed-system proofs on real Windows and Linux,
  documentation and conformance closure.

Later still: macOS support. Offline and relay modes remain design
possibilities (§10), not part of the filed #58–#76 scope.

# 17. Acceptance criteria

v0.1 (ADR 0004) is considered functional when:

1. The binary works on Windows and Linux, in CI on both.
2. It works without a server, standalone.
3. It collects system information (`system.info`).
4. It verifies a signed catalogue.
5. It rejects a tampered catalogue, one signed by an unknown key, or a downgraded catalogue.
6. It refuses a command absent from the catalogue.
7. It refuses a command not authorised by the local policy.
8. It validates parameters before execution and refuses those outside the schema.
9. It returns structured results.
10. It keeps a local log of executions and rejections, with reasons.

Criteria for subsequent phases: installation as a system service with no inbound port, HTTPS and mTLS communication with a server, replay resistance with persistent state, implementation by a third party from the protocol documentation.

# 18. Project philosophy

The agent must remain a simple, stable and independent component.

Business logic, graphical interfaces, dashboards, monitoring rules, scheduling and workflows belong to the servers that use the protocol.

The agent provides the necessary primitives, without imposing their use.

**The protocol defines the contract. The agent guarantees its enforcement. The server provides the intelligence.**
