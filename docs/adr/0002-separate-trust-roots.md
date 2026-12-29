# ADR 0002 — Separation of trust roots and signature format

Status: accepted (phase 0, merged 2026-12-28; v0.1 completed 2026-12-29)

## Context

Sealrun handles four distinct authorities: signing the catalogue, authorising a sensitive operation, signing a binary update, and issuing machine certificates (enrolment). The initial plan did not say whether these authorities share keys. If a single key serves everything, its compromise cancels the whole architecture: catalogue, authorisations and updates fall together. Furthermore, the plan cited "JWS / Ed25519" without defining the exact format; a signature over an ambiguous representation (non-canonical JSON) is a classic source of bypasses.

## Decision

- **Four separate trust roots**, with distinct keys and independent lifecycles:
  1. **catalogue** key(s);
  2. **operator authorisation** key(s), scoped by perimeter (team, fleet, risk level);
  3. binary **update** key;
  4. **enrolment CA** issuing mTLS machine certificates.
- None of these private keys resides on the operational server, except for a possible, documented, limited-scope intermediate enrolment CA. The agent embeds only public keys.
- **No home-grown cryptography**: signed objects (catalogue, operator authorisation, update manifest) use a proven signature envelope — DSSE (Dead Simple Signing Envelope) with Ed25519 — or, failing that, an Ed25519 signature over canonical bytes strictly defined by the specification. The final choice is frozen before v0.1 and accompanied by **published test vectors** allowing a third-party implementation to verify its conformance.
- **Anti-rollback**: every catalogue carries a monotonic version; the agent persists the last accepted version and rejects any lower version, even if correctly signed. Same principle for agent versions (no binary downgrade).
- **Rotation and revocation from the design stage**: the agent accepts a set of public keys per role, identified by key ID; revocation of a key is done by a catalogue or configuration signed by a remaining key of the same role, according to a procedure documented before the first production version. Operator authorisations are short-lived to bound the effect of late revocation.

## Consequences

- Compromising one root does not compromise the others: a stolen operator key signs neither catalogue nor update; a stolen catalogue key authorises no sensitive operation (ADR 0001, local policy).
- Operations must manage four key lifecycles: generation, offline storage, rotation, revocation. This is a real burden, to be documented in an operations guide before the server phase.
- The envelope format and test vectors are part of the public protocol: they are versioned like it.

## Rejected alternatives

- **A single "trust" key**: operational simplicity, but a total compromise point. Rejected.
- **JWS with free-form JSON**: implicit canonicalisation and the diversity of JWS implementations have historically produced bypasses (confused algorithms, ignored fields). Rejected in favour of a strictly scoped envelope.
- **Trust delegated to the server (TLS alone)**: contradicts the central promise; the transport is never a source of trust. Rejected.
