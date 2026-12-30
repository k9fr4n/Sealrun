# Signed update manifest format

The update manifest is a DSSE envelope signed by the dedicated
**update root** key only. The server is an untrusted courier:
it may offer, withhold or corrupt an update, but it cannot
invent one. Trust is the signature, the artefact hashes and
the monotonic build — never the transport.

## Envelope

- DSSE JSON with exactly `payloadType`, `payload`, `signatures`.
- `payloadType` is exactly
  `application/vnd.sealrun.update.v1+json`.
- Exactly one signature. Its `keyid` is the lowercase hex
  SHA-256 of the raw 32-byte Ed25519 public key of a
  provisioned update-root anchor.
- Envelope at most 256 KiB; strict JSON decoding (duplicate
  keys, unknown fields, trailing data and null required
  fields are rejected).
- Verification is Ed25519 over the standard DSSE PAE of the
  exact payload bytes. Signatures under any other root
  (catalogue, operator, job-signing, enrolment CA, machine
  identity) are rejected even when cryptographically valid,
  as is any envelope whose `payloadType` belongs to another
  artefact family.

## Payload

Exactly these fields (unknown fields are rejected):

| Field | Meaning |
|---|---|
| `protocol_version` | string, exactly `"1"` |
| `version` | release version `MAJOR.MINOR.PATCH`, each component `0..999` with no leading zero unless zero itself |
| `build_number` | integer `1..999999999`, exactly `MAJOR*1000000 + MINOR*1000 + PATCH` for `version` |
| `issued_at` | RFC 3339 UTC |
| `expires_at` | RFC 3339 UTC, strictly after `issued_at`, validity window at most 90 days |
| `min_catalogue_version` | integer (`uint64`); `0` means no requirement |
| `min_protocol_version` | string, exactly `"1"` |
| `artefacts` | 1..8 entries, exactly one per shipped `(os, arch)` pair |

Each artefact entry has exactly `os` (`linux` or `windows`),
`arch` (`amd64` or `arm64`), `agent` and `helper`. Each of
`agent`/`helper` has exactly:

- `sha256`: 64 lowercase hex of the raw binary bytes;
- `size_bytes`: integer `1..134217728` (at most 128 MiB);
- `url`: a relative reference (no scheme, no authority, no
  leading slash, no query or fragment, no backslash, no
  empty/dot/dot-dot segments, no percent-encoded separators).

Expired or not-yet-valid manifests (120 s skew allowance)
are refused even with a manual approval file. A manifest
signed by a retiring anchor inside its overlap window is
accepted; past `retire_after` it is refused as revoked. A
revoked signer (record flag, signed revocation list or the
emergency file) is refused as revoked; a stale revocation
state (never fetched, corrupt, or past `next_update`)
refuses as invalid — there is no grace for the update role.

## Verification order (both sides)

Agent and helper independently run, fail-closed at each step:

1. envelope shape and `payloadType`;
2. exactly one signature resolving to a usable update anchor;
3. revocation (revoked beats stale; stale refuses);
4. strict payload schema, bounds, artefact table, and the
   version/build encoding equality;
5. issued/expiry window with 120 s skew;
6. anti-downgrade: build strictly above the persisted
   high-water mark and not the recorded failed build;
7. exactly one entry for this machine's `(os, arch)`;
8. `min_catalogue_version` (agent-side against the locally
   verified catalogue) and `min_protocol_version` exactly
   `"1"`;
9. staged/handoff artefact size and SHA-256 for the pair;
10. local policy: mode, pin, and (manual) approval file;
11. audit-chain health on the verifying side.

## Conformance

Committed fixtures under
`agent/internal/updateverify/testdata/vectors.json` are
produced by an independent test signer (its own PAE) and
verified by the production verifier: valid, wrong
payloadType, wrong root, tampered payload and unknown-field
cases. A fuzz target covers envelope/payload decoding.
