# Sealrun

Sealrun is a lightweight, open-source, cross-platform Go agent for system inventory and remote operations. It is independent of any central backoffice: the agent and any compatible server communicate through an open, documented, versioned protocol (outbound-only HTTPS/mTLS in standard mode), using a signed command catalogue, a local policy veto, and operator-signed authorisation for sensitive operations — so that a compromised server cannot invent commands.

> **Current status: phase 0 (design).** The threat model and architecture decisions are documented; there is no code yet. No feature described in the linked documents should be read as existing.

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

## Documentation

- [Roadmap and detailed plan](docs/ROADMAP.md) — full project plan, phases and acceptance criteria.
- [Threat model](docs/THREAT_MODEL.md) — security promise, assumptions, attackers and scenarios.
- Architecture Decision Records:
  - [ADR 0001 — Signed catalogue as authorisation manifest](docs/adr/0001-catalogue-authorisation-manifest.md)
  - [ADR 0002 — Separate trust roots and signature format](docs/adr/0002-separate-trust-roots.md)
  - [ADR 0003 — Privilege model](docs/adr/0003-privilege-model.md)
  - [ADR 0004 — v0.1 scope](docs/adr/0004-v0-1-scope.md)
  - [ADR 0005 — Apache-2.0 licence](docs/adr/0005-apache-2-0-licence.md)
- [Security policy](SECURITY.md) — how to report vulnerabilities responsibly.

## Licence

Apache-2.0 — see [LICENSE](LICENSE).
