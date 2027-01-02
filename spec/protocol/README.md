# Sealrun protocol specification — v1

> **Security warning — TEST-ONLY keys.** Every private key used by the
> conformance vectors in [`vectors/`](vectors/) is derived from a public,
> deterministic seed printed in §14 (`SHA-256("sealrun-test-only-…")`).
> Anyone can reproduce those private keys. They exist only so that
> independent implementations can check conformance. **A real deployment
> must never trust these keys.** No production private key material
> appears in this directory, and the throwaway generator used to build
> the vectors is deliberately not part of the repository.

**Status: specification only.** This document, the OpenAPI description,
the JSON Schemas, the examples and the conformance vectors define Sealrun
protocol v1 completely enough to implement a compatible agent or server
without reading Go source (roadmap §14). **No agent or server code
implements this protocol yet; nothing here is deployable.** The Go
conformance harness in this directory (`conformance_test.go`) validates
the published artefacts with the standard library only; it ships in no
binary.

The catalogue synchronisation half of this protocol reuses the v0.1
catalogue format unchanged ([`spec/catalogue/`](../catalogue/README.md)):
same DSSE envelope, same payload schema, same key-id derivation, same
anti-rollback. This document never redefines that format differently.

## 1. Global wire rules

These rules apply to every message unless a section says otherwise.

- **Protocol version** is the string `"1"`. Every JSON request/response
  body and every DSSE payload carries `"protocol_version": "1"` as a
  required field, *except* the catalogue envelope/payload, which keep
  their v0.1 shape unchanged (`format_version: 1`, no `protocol_version`
  field added — adding one would break v0.1 verification and is
  forbidden).
- **Base path** is `/v1`. Paths are exact and case-sensitive; no trailing
  slash variants; unknown paths are `404` with the common error body
  (§9).
- **JSON only**, UTF-8, `Content-Type: application/json` on every request
  and response with a body. A missing or non-JSON content type is
  rejected at the HTTP layer (mapping §10).
- **Strict JSON everywhere:** unknown fields rejected, duplicate keys
  rejected, trailing data after the top-level value rejected; numbers
  must be finite and integers must use plain integer syntax
  (`-?(0|[1-9][0-9]*)` — `30.0`, `3e1`, `+30`, `030` and `"30"` are all
  invalid where the schema says `integer`). Receivers must not ignore,
  coerce or default unknown content. This mirrors v0.1 catalogue
  strictness.
- **Timestamps** are RFC 3339 in UTC with the `Z` suffix, second precision
  or finer. Offsets such as `+01:00` are invalid on the wire. Receivers
  parse strictly and reject non-UTC forms.
- **Identifiers** (`machine_id`, `job_id`, `request_id`) are UUIDv4 in
  canonical lowercase hyphenated form
  (`xxxxxxxx-xxxx-4xxx-[89ab]xxx-xxxxxxxxxxxx`). Uppercase, braced or
  version≠4 forms are invalid.
- **No secret** ever appears in a URL, query string, log line or error
  message. The enrolment token travels only in the `Authorization`
  header of `POST /v1/enrol` (§4).
- **No configuration via environment variables** is introduced by the
  protocol; proxy use is the explicit optional `proxy_url` in agent
  config only, never `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`.
- **Compression:** none in protocol v1. `Content-Encoding` other than
  absent/`identity` is rejected, so size caps stay meaningful.
- **Redirects:** the agent must not follow redirects for any `/v1` call;
  a 3xx response is a transport failure (backoff and retry), never a
  silent re-targeting of trust material.

## 2. Size caps

Caps are on raw HTTP body bytes and are enforced **before parsing** (a
body over its cap is rejected without parsing: server `413`; an agent
receiving an oversized catalogue/jobs/heartbeat response treats it as a
transport-class failure; an oversized job envelope inside an otherwise
valid poll response is `job_invalid` for that job, §7). Caps are security
limits against saturation (threat model §5), not hints.

| Message | Direction | Cap |
|---|---|---:|
| `POST /v1/enrol` request | agent → server | 16 KiB |
| `POST /v1/enrol` response | server → agent | 32 KiB |
| `POST /v1/heartbeat` request | agent → server | 16 KiB |
| `POST /v1/heartbeat` response | server → agent | 16 KiB |
| `GET /v1/catalogue` response | server → agent | 1 MiB (v0.1 envelope cap) |
| `GET /v1/jobs` response | server → agent | 256 KiB |
| one job DSSE envelope | inside poll response | 64 KiB serialised |
| job DSSE payload (decoded) | inside envelope | 32 KiB |
| operator-authorisation envelope | inside job payload | 8192 bytes serialised |
| operator-authorisation payload (decoded) | inside envelope | 4096 bytes |
| `POST /v1/jobs/{job_id}/result` request | agent → server | 1 MiB |
| `POST /v1/events` request (DSSE envelope) | agent → server | 256 KiB |
| events acknowledgement | server → agent | 64 KiB |
| result DSSE payload (decoded) | inside envelope | 768 KiB |
| result acknowledgement | server → agent | 4 KiB |
| update manifest envelope | server → agent | 256 KiB, streamed |
| update artefact binary | server → agent | declared `size_bytes`, at most 128 MiB, streamed (never buffered) |
| error body | server → agent | 4 KiB |

The result caps are consistent with the v0.1 policy default
`max_output_bytes` of 1 MiB bounding serialised `data`. A result that
cannot fit is reported locally as `output_too_large` and a valid
(truncated-data) result envelope is sent instead, per the
result-transmission rules; silent truncation of a signed payload is
forbidden.

## 3. Endpoints

Exactly twelve endpoints exist in v1; there are no others.

| Method | Path | Auth | Success | Purpose |
|---|---|---|---|---|
| POST | `/v1/enrol` | bearer token + pinned-CA TLS | `201` | enrolment, certificate issuance |
| POST | `/v1/heartbeat` | mTLS client certificate | `200` | liveness + minimal state |
| GET | `/v1/catalogue` | mTLS | `200` / `304` | catalogue synchronisation |
| GET | `/v1/jobs` | mTLS | `200` | job poll (batch) |
| POST | `/v1/jobs/{job_id}/result` | mTLS | `200` | result submission (idempotent) |
| POST | `/v1/renew` | mTLS client certificate | `200` | certificate renewal with identity-key rotation (issue #44) |
| GET | `/v1/trust-anchors` | mTLS | `200` / `304` | rotated trust-anchor bundles per role; the server is courier only (issue #44) |
| GET | `/v1/revocations` | mTLS | `200` | signed revocation lists per role; the server is courier only (issue #45) |
| GET | `/v1/update/manifest.json` | mTLS | `200` | signed update manifest DSSE envelope; the server is courier only (signed update) |
| GET | `/v1/update/{artefact_path}` | mTLS | `200` | one raw update artefact binary named by the verified manifest; streaming, exact size bound (signed update) |
| POST | `/v1/events` | mTLS | `200` | signed local-check event batches with exact acknowledgement; attempted only after the `events_v1` heartbeat opt-in (issue #68) |
| POST | `/v1/operations` | mTLS | `200` | signed long-operation update batches with exact acknowledgement; attempted only after the `operations_v1` heartbeat opt-in (phase 4B, §8a) |

- **Polling only.** No WebSocket upgrade, no long-poll hold, no
  `Prefer: wait` semantics, and no field reserved for push.
  `GET /v1/jobs` returns immediately with zero or more jobs.
- Heartbeat default interval 60 s, job poll default 30 s (agent config
  bounds are pinned by the configuration specification). On transport
  failure the agent backs off exponentially with jitter, capped
  (initial 5 s, cap 300 s, full jitter), so a server can rely on a
  maximum request rate.
- `GET /v1/catalogue` supports `If-None-Match` with the catalogue payload
  SHA-256 (lowercase hex, quoted ETag) as validator; `304` means "your
  accepted catalogue is current" and has an empty body. A `200` body is
  exactly the v0.1 DSSE catalogue envelope, byte-for-byte the file format
  of `spec/catalogue/`. The agent verifies signature and anti-rollback
  exactly as in v0.1 before accepting; the channel adds no trust.
- `GET /v1/jobs` returns at most **10** job envelopes per poll. An agent
  rejects a poll response with more than 10 jobs **as a whole** (one audit
  rejection with empty `job_id`; never partial acceptance of an
  out-of-spec batch). This is a rejection, not a transport failure. Jobs
  inside a well-framed batch are independent: one invalid job does not
  invalidate valid siblings (§7).
- `GET /v1/revocations` carries no conditional validator (`304` is a
  protocol violation for this endpoint). A `200` body is exactly
  `protocol_version` plus `lists`, at most five DSSE revocation-list
  envelopes (response ≤ 1 MiB, envelope ≤ 256 KiB), each verified,
  accepted and enforced independently against its own role's anchors;
  see [`docs/revocation.md`](../../docs/revocation.md). The heartbeat
  request/response gain the `revocation_versions` object (accepted
  list versions per role; response hint only) and the
  `revocation.v1` capability (issue #45 amendment H).
- `GET /v1/trust-anchors` supports `If-None-Match` with the response
  ETag exactly as catalogue sync pinned; `304` has an empty body. A
  `200` body is exactly `protocol_version` plus `bundles`, a map from
  role name to one DSSE trust-bundle envelope per role the server
  currently carries (maximum 256 KiB). Acceptance is local and
  fail-closed (same-role signer, monotonic `bundle_version`, bounded
  overlap); see §5a.
- Every response, including errors, carries `X-Request-Id` with a UUIDv4
  generated by the server; the agent may send its own `X-Request-Id`
  (UUIDv4) which the server echoes. Request IDs are for correlation only
  and carry no authority.

## 4. Enrolment

### Request — `POST /v1/enrol` (`schemas/enrol-request.json`)

Exactly these fields, all required:

```json
{
  "protocol_version": "1",
  "machine_id": "<uuidv4>",
  "csr_pem": "<PEM CERTIFICATE REQUEST, Ed25519 public key>",
  "agent_version": "<buildinfo version string, 1..64 chars>",
  "platform": "windows | linux",
  "arch": "amd64 | arm64"
}
```

- Header: `Authorization: Bearer <enrolment-token>`. The token is an
  opaque secret: single-use, short-lived (server-side default TTL
  expectation 15 minutes), revocable, never logged by either side, never
  echoed in any response or error. The agent treats it as opaque bytes;
  its format is a server implementation detail bounded by: 16..512
  printable ASCII characters, no whitespace.
- `csr_pem` is a PKCS#10 CSR over the machine Ed25519 key, subject common
  name exactly `machine_id`, one SAN URI
  `urn:sealrun:machine:<machine_id>`, no other SANs, self-signature valid.
  The private key never leaves the machine (roadmap §5.1).
- No hostname, no inventory, no policy content in the enrolment request
  (data minimisation, threat model §5).

### Response `201` (`schemas/enrol-response.json`)

Exactly these fields:

```json
{
  "protocol_version": "1",
  "machine_id": "<same uuidv4 as request>",
  "client_certificate_pem": "<PEM CERTIFICATE issued by enrolment CA>",
  "ca_bundle_pem": "<PEM bundle: server TLS CA root + enrolment chain>",
  "job_signing_public_key": "<base64 std padded, raw 32-byte Ed25519 key>",
  "job_signing_key_id": "<64 lowercase hex = SHA-256 of raw public key>",
  "server_time": "<RFC3339 UTC>",
  "certificate_not_after": "<RFC3339 UTC, = client cert NotAfter>"
}
```

- **Trust bootstrap:** the administrator provisions the server CA bundle
  fingerprint out-of-band in agent config. The enrolment TLS connection
  is validated against a CA whose DER SHA-256 fingerprint equals the
  configured fingerprint, with SAN matching the configured server URL
  hostname; failure is `server_untrusted`, fail closed. There is **no
  TOFU** and no public-CA fallback, at enrolment or ever.
- `ca_bundle_pem` must contain the CA certificate whose DER fingerprint
  equals the configured fingerprint; the agent pins the whole bundle for
  later mTLS. `client_certificate_pem` must chain to a CA in the bundle,
  carry the machine SAN above, bind the CSR public key, and its
  `NotAfter` must equal `certificate_not_after`.
- `job_signing_public_key`/`job_signing_key_id` are pinned locally at
  enrolment (§7). The fingerprint must equal SHA-256 of the decoded key
  or the response is invalid.
- The catalogue trust anchor is **not** delivered or altered by
  enrolment: catalogue keys remain locally configured files exactly as in
  v0.1. A server that could replace the catalogue anchor at enrolment
  would collapse ADR 0002 root separation; the spec forbids any
  catalogue-key field in the enrolment response (unknown-field rejection
  enforces this).
- Enrolment failure statuses: `400` malformed, `401` token
  invalid/expired/replayed (indistinguishable on purpose — the server
  must not oracle which), `409` machine already enrolled, `429` rate
  limited (with `Retry-After` seconds), `5xx` server fault. Error-body
  code for `401`/`409` is `enrolment_rejected` (§10).

## 5. Heartbeat

### Request (`schemas/heartbeat-request.json`), exactly these fields, all required

```json
{
  "protocol_version": "1",
  "machine_id": "<uuidv4>",
  "agent_version": "<1..64 chars>",
  "catalogue_version": 0,
  "uptime_seconds": 0,
  "jobs": { "completed_total": 0, "rejected_total": 0, "failed_total": 0 },
  "capabilities": ["heartbeat.v1", "renewal.v1", "trust-rotation.v1", "revocation.v1", "signed-update.v1"],
  "trust_bundle_versions": { "catalogue": 0, "job_signing": 0, "operator": 0, "update": 0, "ca": 0 },
  "revocation_versions": { "catalogue": 0, "job_signing": 0, "operator": 0, "update": 0, "ca": 0 },
  "agent_build_number": 0,
  "update_outcome": "none",
  "sent_at": "<RFC3339 UTC>"
}
```

- `catalogue_version` is the last accepted catalogue version, `0` if none
  accepted yet; a hint for the server, never an authorisation input.
  `uptime_seconds` is seconds since the agent process started
  (monotonic), never OS uptime. The `jobs` counters are since process
  start, observability only. `capabilities` is a sorted list of at most
  128 unique capability strings (pattern `^[a-z][a-z0-9._-]{0,95}$`);
  phase 4A adds `platform.<os>`, `arch.<amd64|arm64>` and
  `command.<id>.v<schema_version>` for every command compiled in for the
  running OS, whatever the catalogue or policy say; phase 2 defines
  `heartbeat.v1`; phase 3 adds `operator-authorisation.v1`, advertised
  by the agent only when at least one non-revoked operator anchor is
  provisioned locally and local policy mode is `operate`, and
  `renewal.v1` + `trust-rotation.v1` unconditionally (issue #44
  amendment H) — servers must
  ignore unknown capabilities, and capabilities never authorise
  anything (the string is a hint that a well-behaved server may use to
  avoid sending sensitive jobs that will be refused; its absence never
  changes verification). `trust_bundle_versions` (required,
  issue #44 amendment H) is an object with exactly `catalogue`,
  `job_signing`, `operator`, `update`, `ca`, each an unsigned
  integer: the agent's accepted `bundle_version` per role, `0`
  while only bootstrap trust exists. `revocation_versions`
  (required, signed-update companion amendment) mirrors the same
  five-role object with accepted revocation `list_version` values.
  `agent_build_number` (required, signed-update amendment F) is the
  monotonic release build counter encoded from `agent_version`
  (`MAJOR*1000000 + MINOR*1000 + PATCH`), `0` for development builds.
  `update_outcome` (required, amendment F) is exactly one of `none`,
  `staged`, `held`, `installing`, `committed`, `rolled_back`,
  `failed`, `rejected` — the last signed-update outcome, `none`
  before any attempt. The capability `signed-update.v1` is
  advertised unconditionally, like `renewal.v1`. No staging paths,
  approval state or URLs are ever reported. There
  is no other list field in this message. No hostname, platform
  inventory, command list, parameters, policy or secrets in the heartbeat
  (threat model §5, metadata minimisation).

### Response `200` (`schemas/heartbeat-response.json`)

`protocol_version` and `server_time` are required; the rest are optional:

- `next_heartbeat_seconds` (optional integer hint): the agent clamps it
  to **30..300 seconds** regardless of configured interval, then applies
  ±10% jitter. A negative or non-integer hint makes the whole response a
  protocol violation. An absent hint means the configured interval
  applies — a server can therefore neither make the agent hammer nor
  silence it beyond 300 s via hints.
- `catalogue_version` (optional integer ≥ 0): newest catalogue the server
  believes exists; a sync hint only, never a downgrade instruction;
  values below the local version are ignored.
- `jobs_available` (optional boolean, default `false`): an early-poll
  hint only, consumed with the job poll's own minimum interval, never an
  instruction and never an unbounded poll loop.
- `trust_bundle_versions` (optional, issue #44 amendment H): same
  exact five-role unsigned object advertising the highest bundle
  version the server carries per role. Absent means no hint (an older
  server); present must be strict (exact field set, unsigned integers,
  no nulls) or the whole response is a protocol violation. A hint
  above the accepted version triggers a clamped bundle fetch; it can
  never lower, replace or validate trust.
- `update_hint` (optional, amendment F): an object with exactly
  `build_number` (integer `1..999999999`) and `manifest_sha256`
  (64 lowercase hex, the SHA-256 of the manifest DSSE payload
  bytes). It is advisory data: it can cause at most one clamped
  fetch-and-verify attempt (at most one per 300 s, only above the
  local high-water mark), and a fetched manifest whose payload hash
  differs is rejected. A hint never carries a URL and never changes
  local update mode, pin or approval state. Unknown fields, wrong
  types, a null hint or out-of-bounds values reject the whole
  response as a protocol violation.
- `events_v1` (optional boolean, issue #68 amended pin A): the server
  opt-in for signed outbound events. `true` means the server
  implements `POST /v1/events`; absent or `false` means it does not.
  Only after `true` does the agent announce `checks.v1`/`events.v1`
  and deliver event batches; before opt-in the request shape is
  byte-identical to the pre-issue shape. A non-boolean value rejects
  the whole response as a protocol violation. The signal grants no
  authority over catalogue, policy, or jobs.
- `operations_v1` (optional boolean, phase 4B amendment A): the server
  opt-in for signed long-operation updates, an exact mirror of
  `events_v1`. `true` means the server implements `POST /v1/operations`;
  absent or `false` means it does not. Only after `true` does the agent
  announce `operations.v1`, carry the `operations` counters object
  (`{active, unacked_terminal}`) in the heartbeat request, and deliver
  update batches; before opt-in the request shape is byte-identical to
  the pre-4B.1 shape. A non-boolean value rejects the whole response as
  a protocol violation. The server sends this field only to
  4B.1-or-later agents (a pre-4B.1 agent's strict parser would reject
  the whole response). The signal grants no authority: capability and
  opt-in authorise nothing (§8a).
- `server_time` skew is recorded; the agent never steps its clock and
  never uses `server_time` for certificate or job-expiry decisions.

No command, URL, configuration or policy may be pushed via a heartbeat
response; unknown fields are rejected, which enforces this. The clamped
interval hint above is the single pinned server influence on agent
timing.

## 5a. Certificate renewal and trust-anchor rotation (issue #44)

`POST /v1/renew` (request `schemas/renewal-request.json`,
response `schemas/renewal-response.json`, each body at most
64 KiB) runs over the pinned mTLS channel. The request carries
exactly `protocol_version`, `machine_id`, `csr_pem` and
`proof`: a DSSE envelope (`payloadType` exactly
`application/vnd.sealrun.identity-rotation.v1+json`, payload
`schemas/identity-rotation-proof.json`) carrying exactly two
signatures over the same PAE — old identity key and fresh new
identity key — binding `machine_id`, `csr_sha256`,
`server_url`, the bootstrap `ca_fingerprint`, a fresh nonce
and a 600-second window. `key_id` values are the lowercase hex
SHA-256 of the raw 32-byte Ed25519 public key everywhere in
this section (the `ca` bundle role alone uses the SHA-256 of
the certificate DER). The response carries exactly
`protocol_version`, `machine_id`, `certificate_pem`,
`chain_pem`, `not_after`; the agent validates chain (to the
currently trusted CA set), same `machine_id`, exact new key,
clientAuth EKU when present, current validity with no grace,
lifetime at most 398 days and a later `not_after` than the
active certificate, then proves the candidate by heartbeat
before the atomic `current.json` commit. A `404` is handled by
backoff with no state change; the pinned error body with
`error.code` `certificate_revoked` stops renewal fail-closed.

`GET /v1/trust-anchors` (response
`schemas/trust-anchors-response.json`, at most 256 KiB) returns
one DSSE envelope per role the server carries (`payloadType`
exactly `application/vnd.sealrun.trust-bundle.v1+json`;
payload `schemas/trust-bundle-payload.json`): `role`,
monotonic `bundle_version` from 1 (bootstrap is version 0),
`issued_at`/`expires_at` (at most 180 days), and one or two
`keys` entries (exactly one `active`, at most one `retiring`
with `retire_after` exactly `issued_at` + 30 days; validity
windows at most 2 years). For `ca`, entries carry
`certificate_pem` (exactly one self-signed Ed25519 CA
certificate) instead of `public_key`, and CA rotation is
Ed25519-only. Acceptance, in order: strict decode, role
matches stream, signer currently trusted for that same role
and signature verifies (a bundle signed by the key it
introduces never bootstraps), monotonic version (equal
byte-identical is idempotent, lower is rollback), temporal
validity, previously-trusted retiring key only, removal not
before `retire_after`, overlap not beyond 90 days, no
resurrection of removed keys. Acceptance replaces the role's
whole effective set (catalogue standby keys dropped).
Bootstrap anchors keep their merged per-role locations and
formats; a bundle can never create the first anchor of a
role. The full ceremony, file layout and grace table are
normative in `docs/key-rotation.md`.

## 6. DSSE envelopes (shared shape)

Jobs, results and catalogues are DSSE envelopes, exactly the v0.1
envelope shape (`schemas/dsse-envelope.json`):

```json
{
  "payloadType": "<exact string, see below>",
  "payload": "<canonical standard base64, padded>",
  "signatures": [ { "keyid": "<64 lowercase hex>", "sig": "<canonical base64 of 64 bytes>" } ]
}
```

- Exactly one signature, Ed25519 only, no `alg` field and no algorithm
  negotiation. `keyid` is the lowercase hex SHA-256 fingerprint of the
  signer's raw 32-byte public key. `payload` and `sig` are canonical
  standard base64 (decode-then-re-encode must reproduce the input byte
  for byte).
- Signature is Ed25519 over the DSSE Pre-Auth-Encoding of the exact
  decoded payload bytes (never re-serialised):
  `PAE = "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload`,
  lengths in decimal ASCII with no leading zeros.
- Pinned `payloadType` strings (domain separation; never reused with
  different semantics): catalogue `application/vnd.sealrun.catalogue.v1+json`,
  job `application/vnd.sealrun.job.v1+json` (35 bytes), result
  `application/vnd.sealrun.result.v1+json`, operator authorisation
  `application/vnd.sealrun.operator-authorisation.v1+json` (54 bytes,
  phase 3, §7), signed update
  `application/vnd.sealrun.update.v1+json` (signed update; the
  manifest format is specified in `docs/update-manifest.md`).

## 7. Jobs

### Payload (`schemas/job-payload.json`), exactly these fields

```json
{
  "protocol_version": "1",
  "job_id": "<uuidv4>",
  "machine_id": "<uuidv4, must equal this machine>",
  "command_id": "<v0.1 command-id pattern>",
  "parameters": { },
  "nonce": "<64 lowercase hex chars, 32 random bytes>",
  "issued_at": "<RFC3339 UTC>",
  "expires_at": "<RFC3339 UTC>",
  "catalogue_version": 1,
  "requested_timeout_seconds": 30,
  "operator_authorisation": { "...": "DSSE envelope, §7 phase-3 carriage" }
}
```

`requested_timeout_seconds` and (phase 3) `operator_authorisation` are
the only optional fields (`requested_timeout_seconds` integer 1..3600
when present; `operator_authorisation` an embedded DSSE envelope object,
§7 below — a `null` value is `job_invalid`, never absence). Verification
pipeline (deterministic reason codes):
envelope shape and single signature → exact `payloadType` → canonical
base64 and payload cap → pinned `keyid` (`job_unknown_key`) → Ed25519
verification (`job_signature_invalid`) → payload strict decoding and
schema → `machine_id` target (`job_wrong_target`) → lifetime and expiry
(`job_expired`) → catalogue/policy/parameter checks owned by the agent
specifications. A job signed over the wrong `payloadType`, or carrying a
replay of a catalogue/result envelope, is `job_invalid`.

- Jobs are signed with a **dedicated job-signing key**. Its public key
  and fingerprint are delivered at enrolment and pinned locally.
  `keyid` is the lowercase hex SHA-256 of the raw public key. A job whose
  `keyid` differs from the pinned fingerprint is `job_unknown_key`; a
  signature that does not verify is `job_signature_invalid`.
- **Bounded-root rationale (normative):** the job-signing private key
  necessarily lives on/near the operational server (jobs are created
  there), unlike the catalogue/operator/update keys (ADR 0002). Its
  compromise is therefore an accepted residual bounded by construction:
  it can only trigger commands that are compiled in, catalogue-declared,
  policy-authorised and schema-valid, and sensitive commands are still
  refused in phase 2. It cannot invent commands, alter the catalogue,
  widen policy or authorise sensitive operations. This is the same
  residual class as threat model §5 "read-only triggering", now with a
  named key.
- `parameters` is a JSON object (possibly empty), validated later against
  the catalogue schema exactly as in v0.1 (`parameters_invalid`). No
  `script`, `command`, `shell`, `exec` or execution-definition field
  anywhere; strict unknown-field rejection plus these names called out
  explicitly, mirroring the catalogue.
- `machine_id` mismatch is `job_wrong_target`. `expires_at` must be after
  `issued_at` and at most 3600 s after it (longer is `job_invalid`); a job
  received after `expires_at` (allowing 120 s clock skew) is `job_expired`.
  Expiry is defence in depth; persistent anti-replay state is the
  principal protection (threat model §3.4, §6).
- Replay: `job_id` and `nonce` are both single-use per machine. The agent
  persists processed job state (received/running/completed/rejected)
  before and after execution; a retransmitted completed job is never
  re-executed (`job_replay` rejection, or the known result re-sent — exact
  behaviour pinned by the job-execution specification; re-execution is
  forbidden). Corrupt anti-replay state is `job_state_invalid`, fail
  closed, never auto-reset.
- `catalogue_version` is the minimum catalogue version the job was issued
  against (integer ≥ 1). If the agent's accepted catalogue is older, the
  job is refused `command_not_in_catalogue` after a catalogue sync attempt
  (ordering pinned by the job specification); the field never authorises
  anything by itself.
- Effective timeout is `min(catalogue max, policy max, requested if
  present else policy default)` — this is where the v0.1-reserved
  `default_timeout_seconds` policy field takes effect. A requested timeout
  can only shorten, never extend, catalogue/policy bounds.

### Poll response (`schemas/jobs-response.json`)

Exactly `protocol_version`, `server_time`, `jobs` (array of 0..10 DSSE
envelopes, each matching `schemas/dsse-envelope.json`). Framing failures
(unknown fields, >10 jobs, malformed batch fields) reject the whole batch
with `job_invalid`; per-job failures reject only that job (§3).


### Phase 3: operator authorisation carriage (§7 extension)

A sensitive (catalogue `risk: sensitive`) job additionally requires an
operator authorisation: a DSSE/Ed25519 envelope carried in the optional
`operator_authorisation` job-payload field (additive protocol v1 change:
no version bump, no new endpoint; a phase-2 agent strict-rejects the
unknown field and fails closed). The envelope, schemas
(`operator-authorisation-envelope.json`, `operator-authorisation-payload.json`),
exact payload fields, canonical effective-parameter digest, validity
window, binding rules, trust-anchor store and persistent replay store
are pinned in `docs/operator-authorisation.md`; conformance vectors are
in `vectors/operator-authorisation-vectors.json`. In outline:

- Envelope: `payloadType` exactly
  `application/vnd.sealrun.operator-authorisation.v1+json`, exactly three
  keys, exactly one signature, canonical standard base64, `keyid` the
  lowercase hex SHA-256 of the raw 32-byte operator public key, PAE as in
  §6. Serialised envelope ≤ 8192 bytes, decoded payload ≤ 4096 bytes,
  checked before signature work; every envelope defect is
  `operator_authorisation_invalid`.
- Payload: one strict JSON object with exactly the eleven pinned fields
  (`protocol_version` `"1"`, `authorisation_id`/`machine_id`/`job_id`
  UUIDv4, `command_id` catalogue grammar ≤ 64, `parameters_sha256`
  64 lowercase hex, `catalogue_version` integer ≥ 1, `issued_at`/
  `expires_at` RFC 3339 UTC `Z` with lifetime ≤ 900 s, `nonce` canonical
  base64 of exactly 32 bytes, `operator_key_id` 64 lowercase hex equal to
  the envelope `keyid`). No other field exists.
- Presence and policy order (steps 11a-13 of the job pipeline, after the
  phase-2 steps): allowlist first (`policy_command_not_allowed`), then
  sensitive + non-`operate` policy (`policy_sensitive_not_authorised`;
  `read-only` always refuses sensitive), then parameters
  (`parameters_invalid`), then presence: sensitive without the field is
  `operator_authorisation_missing`, read-only with the field is
  `operator_authorisation_mismatch`, `null` is `job_invalid`.
- Verification (steps 14-21): envelope strictness (`…_invalid`), operator
  anchor lookup by role `operator` only (`…_unknown_key`; a catalogue,
  job-signing, CA or identity key is unknown here), revoked anchor
  (`trust_anchor_revoked`, before signature verification), Ed25519 over
  the PAE (`…_invalid`), payload strictness (`…_invalid`), key-id
  consistency (`…_invalid`) versus exact binding to machine, job,
  command, canonical parameter digest, both catalogue versions and the
  job window (`…_mismatch`), temporal validity on the local clock with
  120 s skew both directions (`…_expired`; `server_time` is never used),
  replay check (`…_replayed`), then atomic reservation in the persistent
  replay store before any dispatch (store failure fails closed with
  `job_state_invalid`). The job signature covers the embedded envelope;
  the authorisation signature independently binds the job. Both must
  verify under their separate roots.
- Canonical effective parameters: job parameters after catalogue schema
  validation (the schema subset declares no defaults, so the effective
  set is the validated object as presented; an omitted optional stays
  absent), serialised with sorted keys, pinned string escapes and plain
  integers; non-integer numbers are forbidden for sensitive parameters
  (`parameters_invalid`, and a sensitive schema admitting one is
  `catalogue_invalid`). `parameters_sha256` is the lowercase hex SHA-256
  of those bytes; for sensitive jobs the audit entry records the same
  digest. Read-only jobs keep the phase-2 raw-bytes audit digest.
- Anchors are provisioned only locally by an administrator in the local
  trust store (record: `role`/`key_id`/`public_key`/`provisioned_at`/
  `revoked`; the loader recomputes `key_id`). No server message — job,
  catalogue, heartbeat or enrolment, signed or unsigned — can install
  one. Absent store: read-only runs, no capability, sensitive refused
  `…_missing`/`…_unknown_key`; malformed store: fail-closed for sensitive.
- Replay store: one JSON file in the state directory, records indexed by
  both `authorisation_id` and `nonce`, atomic reservation before
  dispatch, retained until `expires_at` + 120 s + 3600 s, corrupt store
  fail-closed for sensitive and never auto-repaired.
- This issue makes no sensitive command executable: production
  `sealrun serve` still executes no sensitive command (no sensitive
  implementation is registered and no next stage is wired); the
  verifier and a fake next stage are proven by tests (see
  `docs/operator-authorisation.md` and the README status).

## 8. Results and acknowledgement

`POST /v1/jobs/{job_id}/result` (path `job_id` is UUIDv4). The body is a
DSSE envelope (§6) with `payloadType` exactly
`application/vnd.sealrun.result.v1+json`, signed with the **machine
identity key** (Ed25519); `keyid` is the SHA-256 fingerprint of the
machine public key. The server verifies against the enrolled machine
key; a result that does not verify is refused and never recorded as the
job outcome. The decoded payload (`schemas/result-payload.json`) is
exactly:

```json
{
  "protocol_version": "1",
  "job_id": "<uuidv4, = path>",
  "machine_id": "<uuidv4>",
  "command_id": "<command-id>",
  "catalogue_version": 0,
  "status": "success | failed | timeout | rejected",
  "exit_code": 0,
  "started_at": "<RFC3339 UTC>",
  "finished_at": "<RFC3339 UTC>",
  "stdout": "",
  "stderr": "",
  "data": { },
  "agent_version": "<1..64 chars>",
  "error": null
}
```

- Field semantics reuse the v0.1 runner result envelope: `status` enum as
  in v0.1; `exit_code` semantics as in v0.1 (`success`→0, `failed`→1,
  `timeout`→1, `rejected`→3; 2 is a local usage error and never appears
  in a result); `stdout`/`stderr` empty for native structured commands;
  `data` is an object or `null`; `catalogue_version` is the accepted
  catalogue version verified at execution (`0` if rejection preceded
  catalogue verification); `error` is present and exactly `null` on
  success, and exactly `{code, message}` otherwise, with `code` from the
  closed registry (§10) and `message` human-readable with no secret and
  no parameter values. On the wire, `error` is never absent.
- **Idempotency:** the idempotency key is
  `job_id + ":" + lowercase hex SHA-256 of the exact DSSE payload bytes`;
  it is computed by both sides, **never carried as a payload field** (a
  hash of a payload containing itself would be self-referential).
  Retransmission of the same result (same key) returns `409` with the
  acknowledgement below (`status: "duplicate"`), which the agent treats
  as idempotent success, and creates no second record. Same `job_id` with
  a different payload hash after a result was accepted is also `409` but
  echoes the originally recorded `result_sha256` — first accepted result
  wins, mirroring anti-replay; the agent treats the hash mismatch as a
  conflict alarm.
- Acknowledgement (`schemas/result-ack.json`), exactly:
  `protocol_version`, `job_id`, `result_sha256` (lowercase hex SHA-256 of
  the recorded DSSE payload bytes), `status` (`"stored"` on `200`,
  `"duplicate"` on `409`), `server_time`. The agent checks that
  `job_id`/`result_sha256` echo its own values before acknowledging
  anything.
- The agent persists unsent results in a bounded local queue (full queue
  is `result_queue_full`); results are deleted locally only after a `200`
  acknowledgement (a `409` duplicate with the same hash is equivalent).

## 8a. Long-operation updates (phase 4B)

`POST /v1/operations` carries signed operation-update batches from the
agent to the server over the existing mTLS transport (machine
certificate). It is attempted only after the `operations_v1` heartbeat
opt-in (§5); before opt-in nothing is sent, the heartbeat carries no
`operations.v1` capability and no `operations` counters, and long
admissions are refused `operation_channel_unavailable` — an operation
whose outcome could never be reported is never started. Opt-in is
never an authorisation.

The body is one DSSE envelope (§6) with exactly one signature by the
machine identity key, `payloadType` exactly
`application/vnd.sealrun.operation-update.v1+json`, canonical standard
base64 with padding, and `keyid` the lowercase hex SHA-256 of the raw
machine public key. The decoded payload is strict JSON
(`schemas/operation-update-payload.json`), exactly `protocol_version`
(`"1"`), `batch_id` (UUIDv4), `machine_id` (UUIDv4), `sent_at`
(RFC 3339 UTC) and `updates` (1..20 update objects in queue order).
Each update is exactly `operation_id`, `job_id`, `command_id`,
`family`, `seq`, `state`, `phase`, `percent` (null or integer 0..100),
`execute_at`, `updated_at`, `cancellable` and `result` (null unless
terminal; the outcome object shape is enforced by the agent's
strict decoder and fuzz targets — the schema leaves `result`
unconstrained like the §13 union fields, which the pinned
keyword subset cannot express as a null-or-object union). The
terminal outcome object is exactly `{result, reason_code,
detail}`; `detail` is a per-command enumeration token or null
(issue #70 pins the service-control and reboot enumerations),
never a new reason code, and the schema still leaves `result`
unconstrained. Per-family result shapes (issue #72): for
`service_control`, `system_reboot` and `process_terminate`
the terminal `result` is that outcome object; for
`updates_install` it is instead the strict five-field object
`{source, reboot_policy, reboot_pending, reboot_performed,
items}` with `items` entries exactly `{update_id, category,
outcome}` (`category` null when absent from the pending
set). The agent-side operation record keeps the
`{result, reason_code, detail}` outcome object for every
family; only the emitted terminal update result is
family-shaped.
Batch caps: at most 20 updates and at most 262144 bytes of
serialised envelope body. A batch assigned on the agent persists its
`batch_id`/`sent_at` before first transmission, so a retransmitted
batch is byte-identical; the server-side idempotence key is
`operation_id` + `seq` + payload hash.

The acknowledgement is HTTP `200` with a strict JSON body of at most
65536 bytes (`schemas/operation-ack.json`): exactly
`protocol_version` (`"1"`), `machine_id`, `batch_id` and `results`,
where `results` partitions the sent batch exactly — one entry per sent
update, each exactly `{operation_id, seq, disposition}` with
`disposition` in `accepted`/`duplicate`/`rejected`, and rejected
entries carrying exactly one additional `reason` in `invalid`,
`unknown_operation`, `sequence_conflict`. `accepted`/`duplicate`
remove the update and advance the acknowledged sequence; `rejected`
removes it permanently (a rejected terminal update likewise advances
the sequence so retention is not blocked forever); a malformed
acknowledgement (wrong batch or machine, missing/duplicated/unknown
identifiers, unknown fields, oversized body, non-200 status) removes
nothing and the batch is retried under backoff. A `404` is never
delivery: it pauses delivery until opt-in is re-signalled. The queue,
coalescence, reserve rule and undelivered-terminal marker are pinned
in [`docs/long-operations.md`](../../docs/long-operations.md).

## 8b. Software deployment (design only, issue #73)

Software deployment is **specified here and implemented
nowhere**. There is no endpoint for any artefact in this
section, no capability announcing it, no accepted policy
field, and no product parser in the agent: the test-only
validator named below is the sole executable consumer. The
normative detail (trust roots, publisher verification, source
derivation, compiled profiles, detection semantics,
anti-rollback state, audit) lives in
[`docs/design/software-deployment.md`](../../docs/design/software-deployment.md);
this section carries the grammars, caps and verification
order, consistent with the merged DSSE contract of section 6.
No JSON schema files are added for these payloads by this
issue, `openapi.json` is unchanged, and no reason code is
minted: the mapping of every rule below onto the closed
57-code registry of section 10 — including the explicit
phase-5 mint-or-map decisions — is the refusal-mapping table
in that design document (section 16.2).

All four payloads travel in the section 6 DSSE envelope:
exactly one Ed25519 signature, canonical standard base64,
`keyid` the lowercase hex SHA-256 of the raw 32-byte signer
public key, signature over the PAE of the exact presented
payload bytes. Every decoded payload is strict JSON: unknown
fields, missing fields and duplicate keys are defects, and
integers use the section 1 plain-integer syntax. Every
payload in this section is at most **65536 bytes** decoded;
an oversized payload is refused before any signature work on
its contents beyond the envelope checks.

### Deployment key set

Payload type exactly
`application/vnd.sealrun.deployment-key-set.v1+json`, signed
only by the locally provisioned deployment root. Exactly
five fields:

| Field | Grammar and bounds |
|---|---|
| protocol_version | String, exactly "1". |
| key_set_version | Integer at least 1; monotone: above the prior accepted version, or equal with a byte-identical decoded payload (SHA-256 compared) as an idempotent re-presentation; equal-but-different and lower are rollback. |
| issued_at | RFC 3339 UTC, Z suffix, second precision. |
| expires_at | RFC 3339 UTC, Z suffix, second precision; strictly after issued_at, at most 180 days after it. |
| keys | Array of 1 to 4 entries, sorted ascending by key_id, no duplicates. |

Each keys entry has exactly four fields: key_id (64
lowercase hex, equal to the SHA-256 of the decoded raw
public key), public_key (canonical base64 of exactly 32
bytes), not_before and not_after (RFC 3339 UTC, Z, second
precision; not_after strictly after not_before and at most
not_before plus 2 calendar years). The named deviations from the section 5a
trust-bundle shape — no role field, no status or
retire_after (acceptance is stop-on-acceptance), at most 4
keys instead of 2, no certificate form, idempotence compared
over the decoded payload hash rather than the envelope hash,
no active-key-window acceptance check, no removed-key
resurrection registry, and a windowless pinned root anchor —
are normative in the design document section 3.

### Deployment revocation list

Payload type exactly
`application/vnd.sealrun.deployment-revocation.v1+json`,
signed only by the deployment root. Exactly five fields:

| Field | Grammar and bounds |
|---|---|
| protocol_version | String, exactly "1". |
| list_version | Integer at least 1; monotone: above the prior accepted version, or equal with a byte-identical decoded payload (SHA-256 compared) as an idempotent re-presentation; equal-but-different and lower are rollback. |
| issued_at | RFC 3339 UTC, Z suffix, second precision. |
| next_update | RFC 3339 UTC, Z suffix, second precision; strictly after issued_at, at most 24 hours after it. |
| entries | Array of at most 512 entries, sorted ascending by (kind, value), no duplicates. |

Each entry has exactly four fields: kind (exactly
signing_key or manifest), value (64 lowercase hex: a revoked
key_id, or the hex SHA-256 of an exact manifest payload),
reason (exactly key_compromise, superseded,
cessation_of_operation, privilege_withdrawn or unspecified —
the phase-3 enum) and revoked_at (RFC 3339 UTC, Z, second
precision, at most issued_at plus 120 s). No entry may name
the signer: a signing_key entry whose value is the root
signer's own keyid is invalid.

Freshness for both lists above is pinned identically at
admission: the accepted-state age must not exceed 7 days,
the key set expires_at must be strictly after now, and
admission requires now at most next_update for the
revocation list. No skew extends either freshness bound,
and fetch time never counts as freshness. Acceptance-time
issued_at skews mirror their phase-3 precedents exactly and
never extend freshness: a key set issued_at more than 300 s
in the future is invalid (trust-bundle precedent), and a
revocation issued_at more than 120 s in the future is
invalid (revocation ClockSkew precedent).

### Package manifest

Payload type exactly
`application/vnd.sealrun.package-manifest.v1+json`, signed
by a deployment signing key in the accepted key set.
Exactly seventeen fields:

| Field | Grammar and bounds |
|---|---|
| product_id | Identifier: ^[a-z0-9][a-z0-9._-]{1,63}$ |
| publisher_id | Same identifier grammar. |
| version_code | Integer 1 to 9223372036854775807. |
| display_version | String, 1 to 128 printable characters, no control characters. |
| platform | Exactly windows or linux. |
| arch | Exactly amd64, arm64 or all. |
| installer_type | Exactly msi, deb or rpm. |
| artifact_sha256 | Exactly 64 lowercase hex characters. |
| artifact_size | Integer 1 to 2147483648. |
| source_id | Same identifier grammar; never a URL or path. |
| silent_profile_id | Same identifier grammar. |
| detection | Object with exactly the five fields below. |
| uninstall_profile_id | Same identifier grammar, or null. |
| min_agent_version | Three dot-separated decimal components, each 0 to 99999, no leading zeros except the component 0 itself. |
| issued_at | RFC 3339 UTC, Z suffix, second precision. |
| expires_at | RFC 3339 UTC, Z suffix, second precision; strictly after issued_at, at most 90 days after it. |
| supersedes | Integer with the version_code bounds, or null; when non-null strictly below version_code. |

The detection object has exactly five fields: an inventory
source (exactly windows_registry, debian or rpm), a name (1
to 256 printable characters), a publisher (1 to 256
printable characters, or null), an architecture (exactly
x86, x86_64 or arm64, or null) and a version match (the only
defined value is exact_display_version). Coupling rules,
the architecture mapping (manifest amd64 matches inventory
x86_64, arm64 matches arm64, all matches null), the
per-field relevance rule for partial detection, and the
rpm and 32-bit x86 limits are normative in the design
document sections 5.1 and 6.

### Rollback rescue

Payload type exactly
`application/vnd.sealrun.rollback-rescue.v1+json`, signed
only by the deployment root itself. Exactly nine fields:
protocol_version (exactly "1"), product_id (section 5
identifier grammar), from_version_code and to_version_code
(integers with the version_code bounds, the target strictly
below the source), manifest_sha256 (64 lowercase hex),
machine_scope, issued_at and expires_at (RFC 3339 UTC, Z,
second precision; expires_at strictly after issued_at and
at most 24 hours after it), and nonce (canonical base64 of
exactly 32 bytes). The scope is exactly a machine object
(kind machine, one canonical UUIDv4 machine_id) or a list
object (kind list, 1 to 256 distinct canonical UUIDv4
machine_ids); a wildcard in any scope string is invalid.

### Verification order

Manifest verification, first failure wins, in this order:
strict envelope decode; exact payload type; payload size
cap; key-set verification (exact payload type, pinned-root
keyid and signature, exact fields and grammars including
the 180-day expiry window, version above the prior accepted
version or equal with a byte-identical payload hash,
issued_at at most now plus 300 s, expires_at strictly after
now, accepted-age at most 7 days); signer keyid present in
the accepted key set, with its key window covering the
manifest issued_at; revocation-list verification
(pinned-root keyid and signature, exact fields and grammars
including the 24-hour next_update window, issued_at at most
now plus 120 s, the 512-entry cap before entries, per-entry
grammars including the revoked_at bound and the
signer-self-entry ban, entry sorting and duplicates,
version above the prior accepted version or equal with a
byte-identical payload hash, now at most next_update,
accepted-age at most 7 days); signer key not revoked;
manifest payload SHA-256 not revoked; Ed25519 signature over
the PAE; strict payload decode; exact 17-field set; field
types, grammars and bounds; coupling (installer/platform,
arch-all, supersedes below version, the 90-day expiry
window, then the detection couplings); temporal validity
against the local clock; min_agent_version against the
acting agent version; platform and arch against this
machine; anti-rollback against the recorded version_code.
The key-set and revocation-list lists above state their own
internal orders identically. Rescue verification is: strict
envelope decode; exact payload type; size cap; pinned-root
keyid and signature; strict decode and exact fields;
grammars; target below source; the 24-hour expiry window
and temporal validity; scope shape with wildcards refused;
this machine in scope; nonce not previously consumed.

### Vectors

Conformance vectors for all four payloads live at
`testdata/conformance/software-deployment-manifest-v1/`
(manifests, key sets, revocations and rescues, each with
deterministic TEST-ONLY keys whose seed labels are printed
in the files and in section 14's discipline). They are
executed by the test-only validator
`TestSoftwareDeploymentManifestVectors` in
`spec/protocol/software_deployment_test.go` (package
`protocol_test`, standard library only, importing no agent
package and shipping in no binary), which loads the four
files strictly, runs the order above including the
freshness and anti-rollback context carried per vector,
compares outcome and first-failure rule exactly, and
asserts the vectors README verdict table names exactly the
vector set. No product parser exists; if execution ever
required product code, that would be a scope violation of
this issue, not a shortcut.

## 9. Common error body

Error body (`schemas/error.json`), exactly:

```json
{
  "protocol_version": "1",
  "request_id": "<uuidv4>",
  "error": { "code": "<reason code>", "message": "<no secrets>", "retryable": false }
}
```

`message` is diagnostic only; clients branch on `code` and HTTP status,
never on message text.

- **Transport failures are not rejections:** DNS failure, TCP/TLS failure
  (other than trust failure below), timeouts, connection reset, `5xx` and
  `429` produce no audit rejection entry; the agent backs off and retries
  and reflects the state in heartbeat health only.
- **Trust failures are rejections, not transport failures:** TLS chain or
  SAN validation failure against the pinned bundle is `server_untrusted`,
  audited, and never falls back to public CAs, plaintext, or a different
  server.

## 10. Reason-code registry (closed list, 57 codes)

The 19 v0.1 codes are unchanged and never renamed. Phase 2 adds exactly
the 14 codes marked (new) below. Phase 3 registers exactly the 13 codes
marked (phase 3) below, and phase 4A exactly the 5 marked (phase 4A) and phase 4B exactly the 6 marked
(phase 4B) below — 57 in total, no others; codes whose first
producer is a later phase-3 sibling are registered now so no sibling
invents a near-duplicate. Adding any code beyond the 57 requires a spec
PR first. **Producer** is `agent` (produced by the
agent; never sent in an HTTP error body), `server` (sent in an HTTP error
body), or `both`. Agent-produced codes may additionally appear as the
`error.code` inside a signed result payload (§8) where the runner
semantics say so; the HTTP column refers to the HTTP error body only.
**Retryable** is `no` for every code: re-sending the identical input
cannot succeed until the underlying fault (or the peer) changes.
**Audit event** is the v0.1 audit event the code appears under when the
agent acts on it (`execution` for executed-command outcomes, `rejection`
otherwise).

| Code | Meaning | Producer | HTTP | Retryable | Audit event |
|---|---|---|---|---|---|
| `catalogue_missing` | Catalogue file is missing | agent | — | no | rejection |
| `catalogue_invalid` | Catalogue envelope or payload is malformed or violates the catalogue schema | agent | — | no | rejection |
| `trust_store_invalid` | Trusted catalogue key store is malformed or cannot be loaded | agent | — | no | rejection |
| `catalogue_state_invalid` | Anti-rollback state is corrupt or cannot be persisted | agent | — | no | rejection |
| `catalogue_signature_invalid` | Catalogue signature does not verify over the PAE | agent | — | no | rejection |
| `catalogue_unknown_key` | Catalogue signer keyid is not in the trusted key store | agent | — | no | rejection |
| `catalogue_rollback` | Catalogue version is below the accepted version, or equal with a different payload | agent | — | no | rejection |
| `command_not_in_catalogue` | Command is not declared in the accepted catalogue | agent | — | no | rejection |
| `command_not_implemented` | Command is not implemented in this agent binary | agent | — | no | rejection |
| `platform_not_supported` | Command is not supported on this platform | agent | — | no | rejection |
| `policy_missing` | Local policy file is missing | agent | — | no | rejection |
| `policy_invalid` | Local policy is malformed or violates its schema | agent | — | no | rejection |
| `policy_command_not_allowed` | Local policy does not allow this command | agent | — | no | rejection |
| `policy_sensitive_not_authorised` | Sensitive command refused because local policy mode is not `operate` (phase 2 refused in both modes; phase 3 additionally requires an operator authorisation at pipeline steps 13-21) | agent | — | no | rejection |
| `parameters_invalid` | Parameters do not satisfy the catalogue parameter schema | agent | — | no | rejection |
| `audit_unavailable` | Local audit log is unavailable | agent | — | no | rejection |
| `execution_failed` | Command execution failed | agent | — | no | execution |
| `execution_timeout` | Command execution timed out | agent | — | no | execution |
| `output_too_large` | Command output exceeds the local policy limit | agent | — | no | execution |
| `config_missing` | Agent configuration file is missing (new) | agent | — | no | rejection |
| `config_invalid` | Agent configuration is malformed or out of bounds (new) | agent | — | no | rejection |
| `identity_missing` | Machine identity is absent (new) | agent | — | no | rejection |
| `identity_invalid` | Machine identity or enrolment artefacts are corrupt or partial (new) | agent | — | no | rejection |
| `enrolment_rejected` | Enrolment token, machine state or enrolment response rejected (new) | server | 401 / 409 | no | rejection |
| `server_untrusted` | TLS trust failure against the pinned CA bundle or fingerprint (new) | agent | — | no | rejection |
| `job_invalid` | Malformed job, result, envelope or batch, or malformed HTTP-layer input (new) | both | 400 | no | rejection |
| `job_signature_invalid` | DSSE signature does not verify (new) | both | 400 | no | rejection |
| `job_unknown_key` | DSSE keyid is not the pinned or otherwise known signing key (new) | both | 400 | no | rejection |
| `job_wrong_target` | Job or result addressed to another machine, job or client-certificate identity (new) | both | 403 | no | rejection |
| `job_expired` | Job expired beyond the skew allowance, or result outside its validity window (new) | both | 410 | no | rejection |
| `job_replay` | Replayed job, or conflicting duplicate result for an accepted job (new) | both | 409 | no | rejection |
| `job_state_invalid` | Persistent job or anti-replay state is corrupt (new) | agent | — | no | rejection |
| `result_queue_full` | Bounded local result queue cannot accept a result (new) | agent | — | no | rejection |
| `operator_authorisation_missing` | Sensitive job carries no operator authorisation (phase 3) | agent | — | no | rejection |
| `operator_authorisation_invalid` | Operator-authorisation envelope, signature, payload or key-id consistency is malformed or does not verify (phase 3) | agent | — | no | rejection |
| `operator_authorisation_unknown_key` | Authorisation keyid names no provisioned operator anchor (phase 3) | agent | — | no | rejection |
| `operator_authorisation_expired` | Authorisation expired or not yet valid beyond the 120 s skew allowance, local clock only (phase 3) | agent | — | no | rejection |
| `operator_authorisation_mismatch` | Authorisation binding (machine/job/command/digest/catalogue/window) disagrees with the carrying job, or an authorisation is attached to a read-only job (phase 3) | agent | — | no | rejection |
| `operator_authorisation_replayed` | Authorisation id or nonce already reserved in the persistent replay store (phase 3) | agent | — | no | rejection |
| `helper_unavailable` | Privileged helper cannot be reached (phase 3; first produced by the helper sibling) | agent | — | no | rejection |
| `helper_rejected` | Privileged helper refused the request (phase 3; first produced by the helper sibling) | agent | — | no | rejection |
| `trust_anchor_revoked` | Operator anchor named by the authorisation is locally revoked (phase 3) | agent | — | no | rejection |
| `certificate_revoked` | Machine certificate is revoked (phase 3; first produced by the revocation sibling) | agent | — | no | rejection |
| `update_invalid` | Signed update package is malformed or does not verify (phase 3; first produced by the signed-update sibling) | agent | — | no | rejection |
| `update_rollback` | Signed update health check failed and the retained previously approved pair was restored (phase 3; first produced by the signed-update sibling) | agent | — | no | rejection |
| `audit_chain_invalid` | Audit hash chain verification failed (phase 3; first produced by the audit-chain sibling) | agent | — | no | rejection |
| `policy_data_not_allowed` | Local policy does not allow the command data or a gated field (phase 4A) | agent | — | no | rejection |
| `policy_operate_not_authorised` | Operate command refused because local policy mode is not `operate` (phase 4A) | agent | — | no | rejection |
| `command_rate_limited` | Managed job refused by the per-command or hourly read-only rate limit (phase 4A) | agent | — | no | rejection |
| `event_invalid` | Server rejected a signed event as permanently unacceptable in the events acknowledgement (phase 4A; produced by the local checks engine) | agent | — | no | rejection |
| `event_queue_full` | Bounded local event queue reached its cap; transitions are held as markers, never silently dropped (phase 4A; produced by the local checks engine) | agent | — | no | rejection |
| `operation_conflict` | Long-operation admission refused because the concurrency cap is reached or the family lock is held (phase 4B) | agent | — | no | rejection |
| `operation_channel_unavailable` | Long-operation admission refused because the operations updates channel is not opted in or cannot accept the admission under the reserve rule (phase 4B) | agent | — | no | rejection |
| `maintenance_window_closed` | Operation execute_at or start is outside every local maintenance window, or the window was removed before execution (phase 4B) | agent | — | no | rejection |
| `operation_not_found` | Cancellation names an unknown operation_id (phase 4B; produced by the 4B.1 operations mapping layer; the system.reboot_cancel command surface arrives in 4B.2) | agent | — | no | rejection |
| `operation_not_cancellable` | Operation exists but is not in a cancellable state (phase 4B; produced by the 4B.1 operations mapping layer; the system.reboot_cancel command surface arrives in 4B.2) | agent | — | no | rejection |
| `process_identity_mismatch` | Process identity at execution does not match the authorised identity (phase 4B; first produced by the process termination issue) | agent | — | no | rejection |

Pinned wire mappings (the server-writable subset):

| Code | HTTP | Retryable | Notes |
|---|---|---:|---|
| `enrolment_rejected` | 401 / 409 | no | token or already-enrolled; no oracle detail |
| `job_invalid` | 400 | no | malformed job/result/envelope on the wire |
| `job_signature_invalid` | 400 | no | result signature does not verify |
| `job_unknown_key` | 400 | no | unknown signing key id on the wire |
| `job_wrong_target` | 403 | no | result for another machine/job |
| `job_expired` | 410 | no | job/result outside validity window |
| `job_replay` | 409 | no | conflicting duplicate result |

Agent-local-only codes (`—` above) must never be sent by a server and
never expected by an agent in an error body. Malformed JSON, unknown
fields, wrong content type and oversized bodies at the HTTP layer map to
`400`/`413` with a pinned code per endpoint: enrol → `enrolment_rejected`;
heartbeat, catalogue, jobs and result → `job_invalid`. Implementers do
not invent a generic `bad_request` code.

## 11. mTLS and transport requirements

- TLS 1.3 preferred, TLS 1.2 minimum; no plaintext HTTP anywhere,
  including enrolment and including through a proxy (proxy uses
  `CONNECT`, TLS remains end-to-end; the proxy sees no plaintext and
  holds no trust).
- Server authentication: pinned CA bundle from enrolment (or the
  configured fingerprint at enrolment), SAN must match the configured
  server URL hostname, no public-CA fallback, no skip-verify equivalent
  in any implementation.
- Client authentication: machine certificate from enrolment on every
  endpoint except `POST /v1/enrol`. A server must bind the client
  certificate's machine SAN to `machine_id` fields in bodies and reject
  mismatches (`job_wrong_target`, 403).
- The transport is never a trust source: catalogue and job DSSE
  verification happen identically over mTLS, proxy, or any future
  transport (threat model §4.2).

## 12. Versioning and compatibility

- Protocol version `"1"` is the major version. **Strictness tension,
  stated honestly:** under strict unknown-field rejection, new optional
  fields are *not* silently additive — any new field, new enum value, new
  reason code or new endpoint requires a spec revision that both sides
  opt into explicitly; a v1 peer rejects what it does not understand
  rather than ignoring it. Strictness is chosen over silent
  extensibility.
- Breaking changes (field removal/rename, semantics change, cap
  reduction, new required field) require protocol version `"2"` and base
  path `/v2`. A server may serve `/v1` and `/v2` concurrently; an agent
  speaks exactly the version in its config-era spec and never downgrades
  silently.
- Catalogue `format_version` and policy `version` evolve independently of
  protocol version. DSSE `payloadType` strings are versioned independently
  and never reused with different payload semantics.

Compatibility matrix — the only phase-2 combination:

| Protocol `protocol_version` | Catalogue `format_version` | Policy `version` | Meaning |
|---|---|---|---|
| `"1"` | `1` | `1` | Phase-2 wire protocol over the v0.1 catalogue format and v0.1 policy format |

Phase 4A adds catalogue `format_version` 2 and policy `version` 2 under the
same protocol `"1"`; format 1 and version 1 stay accepted. Upgrade agents
before publishing either. See
[command contracts](../../docs/command-contracts.md).

## 13. Schemas and the pinned keyword subset

Schemas under `schemas/` are JSON Schema draft 2020-12 documents restricted
to exactly this keyword subset: `type`, `required`, `properties`,
`additionalProperties: false`, `enum`, `const`, `pattern`, `format`
(`uuid`, `date-time` — checked as UUIDv4 lowercase and RFC 3339 UTC `Z`
respectively, stricter than the generic formats), `minimum`, `maximum`,
`minLength`, `maxLength`, `items`, `maxItems`, `minItems`, `$ref` to
sibling schema files only. Schemas use no other keyword; the harness
fails if one appears, so the subset cannot silently grow. (Including
annotation keywords such as `title`/`description` would grow it; the
schemas therefore carry no annotations — this document is the prose.)

- `additionalProperties: false` is set on **every defined message
  object** (every schema node that declares `properties`). Two fields are
  deliberately *not* defined objects: job `parameters` and result `data`
  are opaque JSON objects whose contents are governed elsewhere — by the
  catalogue parameter schema and the command output contract,
  respectively — bounded by the §2 caps; closing them at this layer
  would forbid every future command parameter. Likewise result `error`
  and `data` are unions (`null` or object; object or `null`) that the
  keyword subset cannot express without composition keywords, so their
  schemas are unconstrained and the harness enforces the §8 union and
  status-consistency rules semantically. Semantic rules the subset
  cannot express (fingerprint equality, expiry windows, idempotency hash,
  status↔`exit_code`↔`error` consistency) live in the same semantic
  layer everywhere; §14 and the harness name them per family.
- `protocol_version` is pinned with `const: "1"` in every schema except
  `catalogue-response.json` and `dsse-envelope.json` (the catalogue
  envelope keeps its v0.1 shape; the shared envelope carries no version
  field).
- `openapi.json` is JSON (a valid YAML 1.2 subset document) precisely so
  the standard-library harness can parse it with `encoding/json`;
  OpenAPI version field is `"3.1.0"`. It contains exactly the seven pinned
  operations, references only the pinned schema files, and every schema
  file is referenced — the two DSSE *payload* schemas are referenced from
  `components.schemas` because payloads travel base64-inside the envelope
  and cannot be request/response bodies directly.

## 14. Conformance vectors

One JSON file per message family under `vectors/`. Each vector object has
`name`, `description`, `kind` (`valid` | `invalid`), `expected`
(`{"outcome": "accept"}`, or `{"outcome": "reject", "code": "<reason
code>"}`), and — except catalogue references — `schema` (the schema file
the `message` is validated against first) and `message` (the exact JSON
value, or for DSSE cases the exact envelope). Context needed to decide the
outcome is carried per vector, never from the wall clock: `now` (RFC 3339
UTC, wherever time matters), `machine_id`, `pinned_public_key_base64` +
`pinned_key_id` (pinned DSSE verification key), `configured_ca_fingerprint`
(enrolment trust anchor), `authorization` (enrolment token header value
for enrolment vectors), `expected_result_sha256` / `prior_result_sha256`
(result idempotency). Batch vectors may carry `expected.jobs`, a per-index
outcome list; the batch itself is then `accept` while individual jobs
reject. Unknown vector-file keys are rejected by the harness.

**TEST-ONLY seeds (public, deterministic; private keys reproducible by
anyone — never trust them in a deployment):** each seed below is
`SHA-256(<label>)` used as an Ed25519 seed (`ed25519.NewKeyFromSeed`):

| Role | Seed label | Public key keyid (SHA-256 of raw key, hex) |
|---|---|---|
| job-signing (TEST-ONLY) | `sealrun-test-only-job-key-v1` | `1d6b4cd6ca0e81e4b0d9b0f3a4de8207df98e4f0c57615ba18a317342161febe` |
| machine identity (TEST-ONLY) | `sealrun-test-only-machine-key-v1` | `9d4bfbb01e492ed13105679bc341c2907fa0aac6dc4595ca3bca9c8b3c5317aa` |
| unknown signer (TEST-ONLY) | `sealrun-test-only-unknown-key-v1` | `3e9e22a1d5651615c58753d06918c875ff9df69b5495cee55fb6a0beda6be2d0` |
| operator authorisation (TEST-ONLY) | `sealrun-test-only-operator-key-v1` | `daaefd5304cda64a30427fbc7a536e8a29376c4a465c6c3e10268bd0fe636cc9` |
| revoked operator authorisation (TEST-ONLY) | `sealrun-test-only-operator-revoked-key-v1` | `64eec625848ff5741616e1897b98a5ea42b880fc2ff17b676f142baf30ee314f` |
| deployment root (TEST-ONLY, §8b) | `sealrun-test-only-deployment-root-v1` | `a0c16893f416c52b05aea587b9983562b22e6f6f8fdc2092f85527081745b987` |
| deployment signing (TEST-ONLY, §8b) | `sealrun-test-only-deployment-signing-v1` | `1c9c32e3c600a4d5ef3d57a43a91c840e5d1a5f5cca8778c649c9c3288ca956f` |
| deployment signing revoked (TEST-ONLY, §8b) | `sealrun-test-only-deployment-signing-revoked-v1` | `bad1f348d737f7d9dadffe98718eee7857b5d16a1fe2d7c8c2064afad9caf227` |
| deployment unknown signer (TEST-ONLY, §8b) | `sealrun-test-only-deployment-unknown-v1` | `ce157ca5edaa585730c6d2f3e87812c2acfdac41ab0f7bf3479c4c57f31988ca` |
| enrolment CA cert (TEST-ONLY) | `sealrun-test-only-enrol-ca-v1` | CA certificate, DER SHA-256 `5d7b79d52a15daee8104cb44c055d6ac10fe96f585cd763a8b0b3ac050634b72` |

Minimum coverage per family (all present):

- **enrol:** valid request, valid response, unknown field, bad UUIDv4,
  non-UTC timestamp, CSR with wrong SAN, response with fingerprint
  mismatch, response with a catalogue-key field (must reject), oversized
  token shape.
- **heartbeat:** valid request/response, unknown field (pushed-config
  attempt in the response), `implemented_commands` carried as an unknown
  field (the pinned message has no such field — `capabilities` is the
  only list field; protocol allows ≤128 while an implementation may send
  exactly `["heartbeat.v1"]`), oversized `capabilities` (>128), negative
  `catalogue_version`, negative `next_heartbeat_seconds` hint.
- **catalogue:** valid envelope, tampered payload, unknown key, rollback
  pair (prior state + downgraded envelope), wrong `payloadType` —
  referenced by name from `spec/catalogue/test-vectors.json`, never
  duplicated. Payload-schema verification itself remains the v0.1
  catalogue specification's domain; the vectors decided here are the
  envelope/trust/signature/anti-rollback decisions.
- **job:** valid signed job, tampered payload, unknown key id, wrong
  `machine_id`, expired job, `expires_at` over `issued_at` + 3600 s,
  `script` field present, unknown field, two signatures, malformed
  base64, batch of 11 (batch-level reject), batch with one invalid
  sibling (sibling isolation).
- **result:** valid signed result, tampered payload, wrong key,
  idempotency-hash conflict with the recorded payload hash,
  error non-null on success, exit_code 2 present (must reject).
- **operator-authorisation:** valid envelope, lifetime exactly 900 s,
  expiry boundary at exactly +120 s, tampered signature, wrong
  `payloadType` (catalogue and job types), zero and two signatures,
  non-canonical base64, oversized decoded payload, unknown payload
  field, malformed UUID and nonce, lifetime 901 s, unknown key, revoked
  anchor, `operator_key_id` mismatch, wrong machine/job/command/digest,
  catalogue version differing from the job field and from the snapshot,
  window not contained in the job window, expired and not-yet-valid.
- **error:** valid error body per wire code in §10, unknown code. (A
  message containing a parameter value is a documentation anti-example
  in `examples/errors.md`, not machine-checked.)

Vectors are checkable without Sealrun code: every field needed for the
expected outcome (pinned key, `machine_id`, prior catalogue state,
current time for expiry) is inside the vector files; time-dependent
vectors carry an explicit `now`; no vector depends on wall-clock time.

## 15. Conformance harness

`conformance_test.go` (package `protocol_test`, standard library only,
imports no `agent/internal/...` package) validates: every `valid` vector
against its schema and the family's semantic rules (DSSE verification with
the vector's pinned TEST-ONLY key, fingerprint derivation, idempotency
hash, expiry against the vector `now`, and for the operator-authorisation
family the pinned anchor/binding/temporal rules), and rejects every
`invalid` vector for the pinned reason category. It also audits the
schema keyword subset and closure, the OpenAPI operation/ref surface, and
the §10 registry table (exactly the 57 codes), and self-tests prove drift
detection (a non-subset schema keyword fails, an extra OpenAPI path
fails, an unknown error code fails). No network, no wall-clock
dependence, no `-short` skipping. If the keyword subset ever proves
insufficient, the escape hatch is a separate maintainer decision to pin a
validator — not an implementer improvisation.

## 16. Security considerations

Mapping of each protocol element to `docs/THREAT_MODEL.md`:

- **Compromised server (§4.1) and the bounded job-signing root.** A
  compromised server can trigger only read-only commands that are compiled
  in, catalogue-declared, policy-authorised and schema-valid (§7 pipeline,
  §8 result signing). The job-signing key is the one signing private key
  that *may* reside near the operational server; §7 states its bounded
  residual normatively. It cannot invent commands, alter the catalogue,
  widen policy, deliver catalogue trust anchors (forbidden in §4), or
  authorise sensitive operations. Phase 2 refused sensitive operations
  outright (`policy_sensitive_not_authorised`); phase 3 (this revision)
  adds the additive `operator_authorisation` job field and the
  `operator-authorisation.v1` heartbeat capability (§7), still without
  making any sensitive command executable in production.
- **Network attacker (§4.2).** TLS/mTLS authenticates a channel, but every
  catalogue and every job and result is verified cryptographically
  independently of the channel (§6 PAE over exact payload bytes, §11).
  Captured-message replay meets persistent anti-replay state and expiry
  (§7), older catalogues meet anti-rollback (§3), and §11 forbids plaintext,
  public-CA fallback and skip-verify equivalents on every leg including
  proxy `CONNECT` tunnels.
- **Malicious or downgraded catalogue (§4.3).** Catalogue synchronisation
  (§3) reuses v0.1 verification and anti-rollback unchanged; a server can
  withhold a newer catalogue but can never move the agent backwards, and
  the catalogue remains an authorisation manifest (ADR 0001) — it contains
  no execution definition, and §7's allowlist rejects execution fields in
  jobs exactly as the catalogue rejects them.
- **Non-privileged local user (§4.5).** Config and identity files are
  admin-owned (pinned by the configuration/identity specifications this
  protocol consumes); the protocol gives a local user no field to spoof a
  `machine_id` (generated locally, §4), widen policy, or read the machine
  private key (never transmitted; §4 CSR carries only the public key).
- **Residual powers (§5) restated for the connected agent.** Read-only
  triggering is bounded by catalogue + local policy + the §7 pipeline;
  inventory exfiltration is bounded by what authorised commands return;
  saturation is bounded by §2 caps, the 10-job batch maximum, poll/heartbeat
  floors and clamped hints (§3, §5); refusal of service (withholding jobs or
  catalogues, refusing results) is accepted — the agent remains functional
  standalone and anti-rollback prevents moving backwards, not withholding;
  metadata observation is minimised — enrolment carries no hostname or
  inventory (§4), heartbeat carries counters and one capability string and
  no secrets (§5), and the token appears only in the §4 header.
- **Anti-replay (§6).** `job_id` + `nonce` single-use with persistent
  processed state, expiry as defence in depth with a 120 s skew allowance
  (§7), and result idempotency by computed payload hash with
  first-accepted-wins conflict handling (§8) — a completed job is never
  re-executed and a retransmitted result never creates a second record.
- **Non-goals (§7).** Server backoffice security, result confidentiality
  after legitimate delivery, and kernel/root compromise are out of scope,
  exactly as in the threat model.

**Honest phase-2 absences:** no certificate renewal, revocation (CRL/OCSP)
or rotation flows; no catalogue-key or job-signing-key rotation flow;
certificate expiry in phase 2 is handled by re-enrolment. Windows ACL
hardening is deferred to packaging (phase 3), as is service installation.
A server can always withhold jobs and catalogues (accepted, §5 above).
Size caps and the batch maximum are security limits (saturation), not
hints, and are presented as such.

## 17. Repository layout (exact)

```text
spec/protocol/
  README.md                  this normative specification
  openapi.json               OpenAPI 3.1.0, JSON
  schemas/
    enrol-request.json
    enrol-response.json
    heartbeat-request.json
    heartbeat-response.json
    catalogue-response.json
    jobs-response.json
    job-payload.json         DSSE payload of a job envelope
    result-payload.json      DSSE payload of a result envelope
    result-ack.json
    error.json
    dsse-envelope.json       shared envelope shape (payloadType/payload/signatures)
    renewal-request.json
    renewal-response.json
    identity-rotation-proof.json  DSSE payload of a renewal proof
    trust-anchors-response.json
    trust-bundle-payload.json     DSSE payload of a trust bundle
    revocations-response.json     courier wrapper for GET /v1/revocations
    revocation-list-payload.json  DSSE payload of a revocation list
  vectors/
    enrol-vectors.json
    heartbeat-vectors.json
    catalogue-vectors.json
    job-vectors.json
    result-vectors.json
    error-vectors.json
    renewal-vectors.json
    trust-bundle-vectors.json
    revocations-vectors.json
  examples/
    enrol.md  heartbeat.md  catalogue.md  jobs.md  result.md  errors.md  revocations.md
  conformance_test.go        stdlib-only vector/schema harness (package protocol_test)
  software_deployment_test.go  test-only §8b deployment validator (package protocol_test)
```

No other files under `spec/protocol/`. `spec/catalogue/` is untouched.
