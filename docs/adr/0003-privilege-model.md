# ADR 0003 — Privilege model: non-privileged agent and minimal helper

Status: accepted (phase 0, merged 2026-12-28; v0.1 completed 2026-12-29)

## Context

The initial plan required a "least-privilege account" and "no SYSTEM/root by default", while also providing for operations that require elevated privileges: restart, starting/stopping services, software installation. Without an explicit architecture, the temptation during implementation is to run the agent as SYSTEM/root "so it works", which turns any agent vulnerability — or any bypass of the trust chain — into total compromise of the machine.

## Decision

- The Sealrun agent **always runs under a dedicated non-privileged account**: dedicated service account under Windows, dedicated system user under Linux. Never SYSTEM, never root.
- Operations requiring privileges go through a **separate privileged helper**, minimal, which:
  - receives only **typed and validated requests** (enumerated operation + typed parameters), never a free command, script or arbitrary path;
  - independently re-verifies that the request corresponds to an authorised operation (defence in depth: the helper does not trust the agent);
  - logs every request received and its result;
  - exposes the smallest possible surface: no network, no parsing of complex formats, authenticated local channel (named pipe with ACLs under Windows, Unix socket with permissions under Linux).
- Under Linux, the helper uses the minimum necessary capabilities (targeted capabilities or strictly enumerated polkit/sudoers rules) rather than full root where possible.
- The agent's sensitive files (machine private key, local policy, anti-replay state, audit log) belong to the service account and are neither readable nor modifiable by non-privileged local users.
- A command that cannot work without privileges and without a helper is classified as sensitive by construction and requires operator authorisation.

## Consequences

- Two components to package and maintain (agent + helper), with a typed local protocol to version. The helper appears only with the first sensitive commands; read-only v0.1 does not need it.
- Compromising the agent does not directly grant privileges: the attacker remains bounded to the typed requests the helper accepts, themselves bounded by the catalogue and local policy.
- Some Windows operations (services, machine registry) will require careful design of the service account ACLs; this is packaging work, not a SYSTEM shortcut.

## Rejected alternatives

- **Agent as SYSTEM/root**: maximum simplicity, maximum risk, contrary to the stated least-privilege principle. Rejected.
- **On-demand elevation by the agent itself** (sudo, runas with a stored secret): the elevation secret becomes the target, and a compromised agent uses it freely. Rejected.
- **Generic "execute this command as root" helper**: equivalent to a root agent with one extra step. Rejected; the helper accepts only enumerated operations.
