# Sealrun catalogue format specification — v1

> **Security warning — test-only keys.** The two keys published in
> `test-vectors.json` are derived from the public, deterministic seeds
> printed in that file (`SHA-256("sealrun-test-only-catalogue-key-v1")`
> and `SHA-256("sealrun-test-only-unknown-key-v1")`). Anyone can
> reproduce the corresponding private keys. They exist only so that
> independent implementations can check conformance. **A real deployment
> must never trust these keys**, and no other private key material
> appears in this repository.

This document specifies the signed command catalogue of Sealrun v0.1
completely enough to implement verification without reading the Go
source. The catalogue is an **authorisation manifest** (ADR 0001): it
declares, for each command, its identifier, platforms, risk level,
parameter schema and maximum duration. Command implementations are
compiled into the agent binary. The catalogue **never** contains a
script, a command line, or any execution definition — and the strict
decoding rules below reject any such field, because only allowlisted
fields are accepted anywhere.

The format is a [DSSE](https://github.com/secure-systems-lab/dsse)
(Dead Simple Signing Envelope) envelope with exactly one Ed25519
signature. Test vectors that execute this specification live in
[`test-vectors.json`](test-vectors.json) beside this file.

## 1. Envelope

The catalogue file is a single JSON object with exactly these keys, all
required, exact case:

| Key | Type | Rule |
|---|---|---|
| `payloadType` | string | Exactly `application/vnd.sealrun.catalogue.v1+json` (41 bytes). Any other value — different case, added parameters, a future `...v2+json` — is rejected. There is no `alg` field and no algorithm negotiation: Ed25519 is the only algorithm. |
| `payload` | string | Canonical standard base64 (RFC 4648 §4, alphabet `A–Z a–z 0–9 + /`, **with padding**) of the payload bytes (§3). Decoding then re-encoding must reproduce the input byte for byte. Decoded payload must be non-empty and at most 512 KiB. |
| `signatures` | array | **Exactly one** entry in v0.1. Zero or more than one is rejected, even if one entry would verify. |

The single signature entry is an object with exactly the keys `keyid`
and `sig`:

| Key | Type | Rule |
|---|---|---|
| `keyid` | string | 64 lowercase hex characters (`^[0-9a-f]{64}$`): the SHA-256 fingerprint of the signer's raw public key (§4). |
| `sig` | string | Canonical standard base64 (as above) of exactly 64 bytes (an Ed25519 signature). |

Canonical base64 — decoding then re-encoding must reproduce the input
exactly — rejects URL-safe alphabets, missing padding, embedded
whitespace or newlines, and non-canonical trailing bits.

## 2. PAE and signature

The signature is Ed25519 (RFC 8032) over the DSSE Pre-Auth-Encoding of
the payload, exactly:

```text
PAE = "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
```

`SP` is one space byte (0x20); `LEN(x)` is the byte length of `x` in
decimal ASCII with no leading zeros; `payload` is the **exact decoded
payload bytes** — never re-serialised, canonicalised, trimmed or
re-encoded JSON. For the pinned `payloadType`, every PAE begins with
the 52 bytes `DSSEv1 41 application/vnd.sealrun.catalogue.v1+json `
followed by the decimal payload length, one space, and the payload.

### Worked known-answer example

Computed independently of any Sealrun code (Ed25519 is deterministic):

- Test-only seed: `SHA-256("sealrun-test-only-catalogue-key-v1")` =
  `7622cf680c8cebafb28aa119a2b20c92ce2ec2216cfa5d9e14770720a19d703b`
- Public key (hex):
  `e1d9decf170747888e1ebf2193e79d7b75db94ef5aa2b0c044d5db8a3d7bd74a`
  (base64 `4dnezxcHR4iOHr8hk+ede3XblO9aorDARNXbij1710o=`)
- `keyid` (hex SHA-256 of the raw public key):
  `31f018a19c9a71e8cd8489d18f461c321aad72592615854805cd00f231b9fee9`
- Payload (268 bytes, compact JSON, no trailing newline):

  ```json
  {"format_version":1,"version":2,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}
  ```

- Payload SHA-256:
  `06475bdf1b6fc34ab337bc14d97d70e435a97b9a579c53a72d9e0ae3d2c34a7e`
- PAE: the 324 bytes `DSSEv1 41 application/vnd.sealrun.catalogue.v1+json 268 `
  followed by the 268 payload bytes.
- Signature over that PAE (base64):
  `uffseejTFe9j5iOiltqnuCL1OkilZYnqLUOqv/86LzI7cdKBPO4sUx1AFL8UawrBzV0y7bj0I3vFO4TW/zihBA==`

If an implementation derives a different public key, keyid or signature
from these inputs, its PAE construction or key derivation is wrong.

## 3. Payload schema

The decoded payload is one JSON object with exactly these keys, all
required:

| Field | Type | Rule |
|---|---|---|
| `format_version` | integer | Exactly `1`. Any other value is rejected in v0.1; a future format is refused, not best-effort parsed. |
| `version` | integer | Monotonic catalogue version, `1 ≤ version ≤ 2^64−1`. `0` and negatives are rejected. |
| `issued_at` | string | RFC 3339 in UTC ending in `Z` (offsets such as `+01:00` rejected; fractional seconds allowed). Informational only: it is validated for form but **never compared to the local clock** in v0.1 — a catalogue "from the future" is accepted if everything else verifies (see §9, no expiry). |
| `commands` | array | 0 to 256 command objects. An empty array is valid and meaningful: the signed kill-switch that withdraws every command. |

There is no `expires_at` and no other field. Each command object has
exactly these keys, all required:

| Field | Type | Rule |
|---|---|---|
| `id` | string | Grammar below; unique within the catalogue. |
| `platforms` | array of strings | 1 to 3 entries, each one of `windows`, `linux`, `darwin`; no duplicates; order preserved as signed. A `darwin`-only command is a valid catalogue entry — refusing it on the running OS is the runner's job, not verification's. |
| `risk` | string | Exactly `read-only`, `operate` (format 2 only) or `sensitive`. (The field is `risk`, not `mode:`.) |
| `max_timeout_seconds` | integer | `1` to `3600` inclusive. |
| `parameters` | object | Parameter schema (§5). |

Command ID grammar: `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`, total length
at most 64 characters — at least two dot-separated segments, each
starting with a lowercase letter. `system.info` and
`system.reboot_cancel` are valid; `info`, `System.info`,
`system_info`, `system..info`, `system.2fa`, `system._info` and
`system.info.` are not. Duplicate IDs within one catalogue are
rejected.

## 4. Trusted key store

Trusted catalogue public keys are configured locally by the
administrator in a **trust directory** (default `<config>/trust/`; see
§8 for default locations). They are never embedded in the binary and
never delivered by the server: the transport is never a source of
trust. The agent verifies only; no private key resides on the agent
machine.

- **One key per file**, named `<keyid>.pub`, where `keyid` is the
  lowercase hex SHA-256 fingerprint of the raw 32-byte Ed25519 public
  key — the keyid derivation of §2. The fingerprint *is* the identity:
  envelope `keyid`, file name and audit log all denote the same thing.
- **File content:** canonical standard base64 of the raw 32-byte public
  key, optionally followed by one trailing newline (`\n` or `\r\n`).
  Nothing else — no PEM armour, no comments, no BOM, no extra
  whitespace. File size at most 1 KiB.
- **Loading is fail-closed and total.** Any malformed entry fails the
  whole load: a non-regular file or subdirectory, a symlink (copy the
  real file — a symlink would let the trust root be redirected),
  a file not named `<64 lowercase hex>.pub`, undecodable or
  non-canonical base64, a decoded key that is not 32 bytes, a file name
  that does not match the fingerprint of its content, an unreadable
  file, or more than 64 files. No key is ever silently skipped.
- A **missing or empty** trust directory is not an empty store: it
  rejects every catalogue as signed by an unknown key (§7).

### Rotation and revocation (v0.1 limits, honestly)

Rotation in v0.1 is purely operational: add the new key file (both keys
trusted during the transition), publish catalogues signed by the new
key at a higher version, then remove the old key file. Revocation is
removing the file. There is **no signed revocation list in v0.1**; the
signed-revocation procedure of ADR 0002 is a pre-production obligation,
not implemented here. There is exactly one signature per catalogue, so
there is no threshold scheme to half-accept.

## 5. Parameter-schema subset and parameter validation

> **This is a closed subset, not JSON Schema.** Full JSON Schema
> (`$ref`, formats, patterns, nested composition) is deliberately not
> supported. The subset below is sufficient for typed native commands,
> and anything outside it is rejected at catalogue verification time.

A schema object has exactly these keys, all required:

```json
{
  "type": "object",
  "properties": { "<name>": { "<property schema>" } },
  "required": ["<name>"],
  "additional_properties": false
}
```

- `type` is exactly `"object"`. `additional_properties` must be present
  and exactly JSON `false`; `true` or a missing key is rejected (an open
  parameter set would let a server smuggle undeclared inputs to a
  native command).
- `properties` is an object of 0 to 64 entries. Property names match
  `^[a-z][a-z0-9_]{0,63}$`. `required` is an array of at most 64 names,
  no duplicates, each naming a declared property. The empty schema
  (`properties: {}`, `required: []`, `additional_properties: false`,
  as in `system.info`) refuses every parameter.
- A property schema's keys are a subset of
  `{type, enum, minimum, maximum, min_length, max_length, items,
  min_items, max_items}`, with `type` required and exactly one of
  `string`, `integer`, `number`, `boolean`, `array`.
  Applicability is strict — an inapplicable constraint is rejected, not
  ignored:
  - `minimum`/`maximum`: only for `integer`/`number`. JSON numbers,
    finite, absolute value ≤ 2^53 (compared exactly, before float
    rounding); for `integer` they must additionally use plain integer
    syntax (§6). `minimum ≤ maximum` when both present. Bounds are
    inclusive.
  - `min_length`/`max_length`: only for `string`. Integers `0..65536`,
    `min_length ≤ max_length` when both present. Lengths count Unicode
    code points, not bytes.
  - `enum`: only for `string`/`integer`/`number` (not `boolean`, not
    `array`). Non-empty array of at most 64 values, each of the
    property's type (integer values in integer syntax), no duplicates
    under numeric equality for numbers, and each value must itself
    satisfy the declared bounds/lengths — a broken enum is a broken
    catalogue, rejected at verification time.
  - `array` (additive extension, issue #72; `format_version` stays 2):
    an `array` property requires `items`, a nested string-typed
    property schema (its own `min_length`/`max_length` apply per item;
    the item type must be exactly `string`). `min_items`/`max_items`
    bound the item count (integers `0..65536`, `min_items ≤ max_items`
    when both present). `enum`, `minimum`, `maximum`, `min_length` and
    `max_length` never apply to the array property itself, and
    `items`/`min_items`/`max_items` apply only to `array` properties —
    every other combination is rejected. A valid value is a JSON array
    of strings satisfying the count bounds and, per item, the `items`
    length bounds (code points, like `string`); non-string items are
    invalid.
- No default values in v0.1.

### Validating parameter values against a schema

- The parameters document must be at most 64 KiB, exactly one JSON
  object, no duplicate keys, no trailing data, nesting depth at most
  16, valid UTF-8, no BOM. Empty input, `null`, arrays and scalars are
  invalid (the caller supplies `{}` for "no parameters").
- Every `required` property must be present; a present `null` is a type
  mismatch, not a satisfied requirement.
- Any property not declared in `properties` is invalid.
- Types are exact, never coerced: `string` is a JSON string (lengths in
  code points, inclusive); `integer` is a JSON number in plain integer
  syntax within `int64` range (`1.0` and `1e2` are invalid even though
  integral); `number` is any JSON number converting to a **finite**
  float64 (`1e999` overflow and `1e-999` underflow are invalid);
  `boolean` is JSON `true`/`false` only.
- `enum` membership is semantic: strings compare exactly, numbers
  compare numerically (`1` matches enum `1.0` for a `number` property),
  integers compare exactly. `minimum`/`maximum` are inclusive.
- Every failure is a rejection with code `parameters_invalid`; messages
  name the property but never echo its value.

## 6. Strict JSON decoding

One strictness regime applies to every JSON document verification
parses (envelope, payload, state file, parameter values):

- Valid UTF-8, no byte-order mark. Exactly one JSON value;
  leading/trailing JSON whitespace allowed, any other trailing data
  rejected. Maximum nesting depth 32 (16 for parameter values).
- Object keys are exact-case and restricted to the allowed set for that
  object; **any unknown key anywhere is rejected**. This allowlist —
  not a blocklist — is what rejects execution fields (`script`,
  `command`, `shell`, `exec`, `command_line`, `powershell`, `argv`,
  `path`, and every unlisted synonym) at any nesting level.
- **Duplicate object keys are rejected everywhere**, at any nesting
  level (detected with a token-stream scan; standard decoders silently
  keep the last duplicate).
- `null` is rejected for every field, array, object and string in the
  envelope, payload and state file. Absence and `null` are not
  interchangeable.
- Integer fields must use plain integer syntax `-?(0|[1-9][0-9]*)`:
  `30.0`, `3e1`, `+30`, `030` and `"30"` are all rejected even when
  numerically integral. No silent coercion anywhere.
- Wrong types are rejected, never converted and never a panic.

Size limits (checked before expensive work; flooding is bounded
locally, threat model §5):

| Document | Limit |
|---|---|
| Envelope file | ≤ 1 MiB, enforced while reading |
| Decoded payload | ≤ 512 KiB, non-empty |
| Commands / properties / required / enum values | ≤ 256 / 64 / 64 / 64 |
| Parameter values | ≤ 64 KiB |
| State file | ≤ 4 KiB |
| Trust key file / trust directory | ≤ 1 KiB / ≤ 64 files |

## 7. Verification order and reason codes

Checks run in exactly this order, so the reason code is deterministic
when several faults coexist:

1. **Envelope strict decoding** (size, UTF-8, one object, exact keys,
   no duplicates, pinned `payloadType`, exactly one signature, `keyid`
   form, canonical base64, payload bounds, signature length) →
   `catalogue_invalid`.
2. **Trust lookup** by `keyid`. Absent (including nil/empty store, or a
   missing/empty trust directory) → `catalogue_unknown_key`. The
   payload is not parsed before this point: unauthenticated content
   gets no parser beyond the envelope shell and base64.
3. **Ed25519 verification** over the PAE → `catalogue_signature_invalid`
   on failure. A tampered payload is reported here even if the
   tampering also made it invalid JSON.
4. **Payload strict decoding and semantic validation** (schema, IDs,
   platforms, risk, timeout, parameter schemas) → `catalogue_invalid`.
   A correctly signed catalogue containing an execution field is
   caught here: signature validity never excuses forbidden content.

Anti-rollback (§8) runs only after all four steps pass. Every refusal
carries a stable `snake_case` reason code, never renamed once shipped:

| Code | Condition |
|---|---|
| `catalogue_missing` | Catalogue file missing |
| `catalogue_invalid` | Envelope/payload strict-decoding or semantic failure (incl. wrong `payloadType`, signature count/form, size limits, unknown/duplicate/wrong-case keys, bad `format_version`/`version`/`issued_at`, ID/platform/risk/timeout violations, parameter-schema violations) |
| `catalogue_unknown_key` | `keyid` not in the trust store; trust directory missing or empty; nil store |
| `trust_store_invalid` | Any malformed trust-directory entry; empty trust-dir path; other trust I/O errors (whole load fails) |
| `catalogue_signature_invalid` | Signature does not verify over the PAE |
| `catalogue_rollback` | Version lower than last accepted, or equal version with a different payload hash |
| `catalogue_state_invalid` | State corrupt/malformed/unreadable, state directory cannot be created, or new state cannot be persisted (fail closed; catalogue not accepted) |
| `parameters_invalid` | Parameter values outside the declared schema |

Fail-closed everywhere: on any error no catalogue is accepted, no state
advances, and nothing executes. There is no warning-and-continue path.

## 8. Default locations and anti-rollback state

Default locations (no environment-variable configuration in v0.1;
explicit CLI flags may override paths in later phases):

| | Config dir | State dir |
|---|---|---|
| Windows | `%ProgramData%\Sealrun\` | `%ProgramData%\Sealrun\state\` |
| Linux | `/etc/sealrun/` | `/var/lib/sealrun/` |

On Windows, `ProgramData` is read from the environment (the
OS-defined location); if unset, empty or not absolute, the agent fails
closed rather than guessing. Any other GOOS (including `darwin` in
v0.1) has no defaults and fails closed. Default files:
`<config>/catalogue.json`, `<config>/trust/`, `<config>/policy.yaml`,
`<state>/catalogue-state.json`, `<state>/audit.log`. Following a
symlink for the catalogue file itself is acceptable (the administrator
placed it and its content is authenticated by signature) — deliberately
unlike trust key files (§4).

### State file format

`<state-dir>/catalogue-state.json`, one compact JSON object with a
trailing newline, exactly these keys, decoded with the same strictness
as the payload (exact keys, no duplicates, no `null`, integer syntax,
hash/keyid forms, `last_accepted_version ≥ 1`, ≤ 4 KiB):

```json
{"last_accepted_version":2,"catalogue_sha256":"<64 lowercase hex>","signer_key_id":"<64 lowercase hex>","accepted_at":"2026-01-01T00:00:00Z"}
```

`catalogue_sha256` is the hex SHA-256 of the exact payload bytes.
`accepted_at` is RFC 3339 UTC from the local clock at acceptance.

### Semantics

| Situation | Result |
|---|---|
| No state file (first use) | Accept; create the state (creating the state directory `0700` on Linux if needed) |
| Higher version | Accept and atomically persist the new state **before** returning the catalogue. If persistence fails, the catalogue is **not** accepted (`catalogue_state_invalid`) and the previous state is left intact, so the same catalogue can be presented again once fixed |
| Equal version, same payload hash | Accept idempotently; the state file is **not** rewritten (original `accepted_at` stands; works even with a read-only state directory) |
| Equal version, different payload hash | Reject `catalogue_rollback` — same-version substitution is a rollback in effect, even if correctly signed (the state signer need not equal the current signer, nor still be trusted) |
| Lower version | Reject `catalogue_rollback`, even if correctly signed |
| Corrupt/malformed/unreadable state | Reject `catalogue_state_invalid`; the file is left byte-for-byte untouched — never deleted, reset or "repaired" automatically, since resetting the counter would silently reopen rollback. **Recovery is an administrator act:** inspect the file, then remove or restore it |

On every rejection the state file is untouched. A catalogue that fails
verification never touches the state file, and acceptance precedes
policy: the state advances on acceptance even if policy later refuses
every command in it.

**Atomic persistence:** write to a temporary file in the same directory
(created `0600`), write the full content, fsync the file, close, rename
over `catalogue-state.json`, then fsync the directory where the
platform supports it (Linux; skipped on Windows, where rename replaces
the destination). The temporary file is removed on any failure. A crash
leaves either the old state or the new state, never a torn one; a
leftover `*.tmp-*` file after a crash is inert and may be cleaned by
the administrator (the agent ignores it).

**Single-process assumption:** v0.1 assumes one agent process per state
directory (standalone CLI now, one service later); there is no
inter-process locking. The state is only as trustworthy as the state
directory's permissions (ADR 0003: owned by the agent account, not
writable by non-privileged local users; packaging enforces this, the
library documents it).

## 9. Security notes

- **No expiry in v0.1.** There is no `expires_at`; `issued_at` is never
  compared to the local clock. Withholding a newer catalogue is an
  accepted residual power (threat model §5): a server that suppresses
  updates keeps an old — but never a *downgraded-below-accepted* —
  catalogue in force, bounded by the kill-switch mechanism (a signed
  empty catalogue) whenever a newer catalogue does arrive.
- **Exactly one signature.** Multi-signature and threshold schemes are
  future format decisions, not something to half-accept.
- **No algorithm negotiation.** Ed25519/DSSE only; nothing to confuse.
- The catalogue key is its own trust root (ADR 0002), separate from
  operator authorisation, update and enrolment keys. Its private key
  never resides on the operational server or the agent machine.

## 10. Test vectors

`test-vectors.json` (this directory) is part of the public protocol,
versioned like it, and reusable without the Go code. Its schema is
exact (the reference harness decodes it strictly and fails on unknown
keys):

```json
{
  "format_version": 1,
  "description": "Sealrun catalogue test vectors. TEST ONLY keys: ...",
  "test_keys": [
    {"name": "catalogue-test", "seed_hex": "<64 hex>",
     "public_key_base64": "<base64 of 32 bytes>", "keyid": "<64 hex>"}
  ],
  "vectors": [
    {"name": "valid-v2", "description": "...",
     "envelope": {"payloadType": "...", "payload": "...", "signatures": [ ]},
     "trust_keyids": ["<keyid>"], "prior_state": null,
     "expected": {"outcome": "accepted", "code": null, "version": 2}}
  ]
}
```

Each vector has exactly `name`, `description`, exactly one of
`envelope` (object) or `envelope_raw` (string, for envelopes that are
not valid JSON, e.g. trailing data), `trust_keyids` (subset of
`test_keys` installed in the trust directory), `prior_state` (`null`
or a state object with the four pinned state fields), and `expected`
with `outcome` (`accepted`/`rejected`), `code` (exact reason code or
`null`) and `version` (accepted version or `null`). The 17 pinned
vectors cover: valid first use, the empty-commands kill-switch, a
darwin-only catalogue, tampered payload, unknown key, downgrade,
equal-version substitution, equal-version idempotent re-presentation,
an execution field, an unknown top-level field, wrong `payloadType`
(signed over the wrong type, so only the pin rejects it), malformed
base64 payload/signature, zero/two signatures, version zero, and
trailing data. All payloads are signed with the catalogue test key
unless the vector states otherwise, so each isolates one fault.

**To verify an implementation:** for each vector, build a trust
directory from `trust_keyids` (file `<keyid>.pub`, content the key's
`public_key_base64` from `test_keys`), materialise `prior_state` if
present, run full verification plus anti-rollback acceptance, and
assert the outcome, the exact reason code, the accepted version, and
the state afterwards (advanced on acceptance; byte-identical or still
absent on rejection; unchanged for `equal-version-same-hash`).

**Regeneration:** Ed25519 is deterministic, so the file is byte-stable
under regeneration. Procedure: derive both keys from the pinned seeds
above; build each payload exactly as specified by the vector
descriptions; sign the PAE (§2) of each with `crypto/ed25519`; write
the JSON in the schema above (the reference vectors were produced by a
throwaway generator that is deliberately not part of the repository —
signing code must never ship in the agent). Before trusting regenerated
output, check `valid-v2` against §2 byte for byte (public key, keyid,
payload hash, signature); a mismatch means the PAE implementation is
wrong — never "fix" the pinned values to match code.

## 11. Versioning

`format_version` (payload field) and the `payloadType` version move
together. An incompatible change bumps **both**, and agents built for
the old format reject the new format (unknown `payloadType` /
`format_version ≠ 1`) rather than misparsing it. (`version`, by
contrast, is the monotonic anti-rollback counter of §8 and has nothing
to do with format compatibility.)
