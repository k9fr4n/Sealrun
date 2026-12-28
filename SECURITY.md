# Security Policy

Sealrun is a machine administration agent: its security is its core purpose. Please report vulnerabilities responsibly.

## Reporting a vulnerability

- **Do not publicly disclose** a vulnerability before a fix is available: no public issue, no pull request describing the flaw, no external publication.
- Use GitHub's private reporting: the repository's **Security** tab → **Report a vulnerability** (GitHub Security Advisories).
- Describe the attack scenario, the affected versions, and if possible a minimal proof of concept. State which attacker in the [threat model](docs/THREAT_MODEL.md) is concerned (compromised server, network, catalogue, operator, local user, compromised agent).

## What you can expect

- Acknowledgement from the maintainer as soon as possible.
- An assessment of the impact against the threat model: a flaw that breaks the documented security promise is treated with maximum priority.
- Coordinated disclosure: publication of the security advisory once the fix is available, with credit to the reporter if they wish.

## Scope

In scope: the agent, the privileged helper, the catalogue and authorisation formats, signature verification, local policy, anti-replay and anti-rollback, and the update chain.

Out of scope: scenarios explicitly excluded from the threat model (kernel or local administrator compromise of the machine, physical attacks), as well as the security of third-party servers implementing the protocol.
