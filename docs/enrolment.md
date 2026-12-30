# Machine enrolment (`sealrun enrol`)

> **Status: enrolment (plus the heartbeat transport).** The agent
> can enrol **once**, in the foreground: it proves possession of
> its machine key with a CSR, presents a single-use bearer token
> over fingerprint-pinned TLS, validates the server response
> exhaustively, and stores the enrolment artefacts atomically
> under `<state>/enrolment/`. `sealrun serve`
> ([`docs/transport.md`](transport.md)) now presents the stored
> client certificate for mTLS heartbeat only. **Still nothing
> further:** there is no catalogue synchronisation, no job
> polling or execution, no result transmission and no `status`
> command. Certificate renewal in phase 2 **is**
> re-enrolment (`--force-reenrol`); there is no rotation or
> revocation checking. Windows ACL hardening is deferred to
> packaging (phase 3), as in
> [`docs/configuration.md`](configuration.md). **Nothing in this
> repository is deployable against a phase-2 server** — no server
> implementation exists here (the `httptest` fixtures in tests
> are test-only and never shipped).

Referenced security context: threat model §1 (the promise),
§4.1 (compromised server), §4.2 (network attacker; transport is
never a trust source), §4.5 (non-privileged local user), §5
(residual powers, metadata minimisation); ADR 0002 (separate
trust roots: the enrolment CA is its own root, and enrolment
never delivers catalogue/operator/update trust material) and
ADR 0003 (unprivileged agent; the private key belongs to the
service account). Wire format: [`spec/protocol/`](../spec/protocol/README.md)
§4 (caps 16 KiB request / 32 KiB response, `POST /v1/enrol`).

## Command

```text
sealrun enrol (--token-file PATH | --token-stdin) [--config PATH] [--state-dir PATH] [--force-reenrol [--fresh-key]]
```

- Exactly one of `--token-file` / `--token-stdin` is required;
  both or neither is a usage error (exit 2, usage text on
  stderr, nothing on stdout). There is deliberately **no**
  `--token VALUE` flag (argv is world-visible in process listings
  and shell history) and no environment-variable token source.
  Unknown flags, duplicated flags, `--force-reenrol=<value>` /
  `--token-stdin=<value>`, and extra positional arguments are
  usage errors; positional values are never echoed.
- `--config` / `--state-dir` follow the pinned resolution from
  issue b: state dir is `--state-dir` flag, then config
  `paths.state_dir`, then the OS default. Enrolment always loads
  a config (explicit `--config`, else the OS default file):
  `server.url` and `server.ca_fingerprint` exist nowhere else.
  An explicitly named broken config fails (`config_missing` /
  `config_invalid`, exit 3) and is never ignored.
- Output is exactly one JSON object on stdout, newline
  terminated, stderr empty for outcomes. Success (exit 0):

  ```json
  {"status":"enrolled","machine_id":"...","fingerprint":"<machine key fingerprint>","job_signing_key_id":"...","certificate_not_after":"<RFC3339 UTC>","enrolment_dir":"..."}
  ```

  Failure is `{"status":"rejected","error":{"code":"...","message":"..."}}`
  with exit 3 for trust/config/identity/enrolment rejections and
  exit 1 for transport failure (after the single pinned attempt)
  or local I/O failure. The token, private key, CSR and
  certificate contents never appear in output.
- It is a one-shot foreground command: it does not daemonise,
  loop or schedule anything, and makes **exactly one** network
  attempt when it gets that far. Retry semantics are manual
  re-run by the administrator/provisioning system, because after
  any response (or a mid-request transport failure) the agent
  cannot know whether the single-use token was consumed. Many
  failure messages therefore say a fresh token may be required.

## Token handling

- Sources: `--token-file PATH` or `--token-stdin` only. File
  reading reads at most 4 KiB (larger is invalid before
  parsing); stdin is read to EOF under the same cap. At most one
  trailing LF or CRLF is stripped; any other whitespace anywhere,
  empty content, or non-printable/non-ASCII bytes are invalid.
  Valid shape: 16..512 printable ASCII characters (bytes
  `0x21`–`0x7e`, which excludes all whitespace). The agent treats
  the token as opaque — no structure parsing, no expiry
  inference. A malformed shape fails locally
  (`enrolment_rejected`, exit 3, **zero network requests**) so it
  cannot burn a server-side attempt or leak shape information.
  A missing/unreadable/oversize token file collapses to the same
  generic `enrolment token is invalid` rejection.
- The token exists only in memory (the raw buffer is zeroed
  best-effort after use), is sent only as
  `Authorization: Bearer <token>` on the single enrolment
  request over the pinned-TLS connection, and is never written
  to disk, config, state, the audit log, or any output. Error
  messages echo no prefix or suffix of it.
- The token file is not deleted or modified by the agent. Server
  side (specification, not agent-enforced): single-use, default
  TTL 15 minutes, revocable. Provisioning systems should deliver
  it with `0600` permissions and delete it after successful
  enrolment.

## Administrator flow

1. **Provision the CA fingerprint out-of-band.** Obtain the
   server CA root certificate through a channel independent of
   the server, compute the SHA-256 of its **DER** encoding as 64
   lowercase hex, and put it in `server.ca_fingerprint`
   (full procedure in
   [`docs/configuration.md`](configuration.md)). Never take the
   CA or its fingerprint from the server itself; there is no
   TOFU and no public-CA fallback, ever.
2. **Write `config.yaml`** with `server.url` (the hostname is the
   expected TLS SAN) and validate it:
   `sealrun config validate`. Set `proxy_url` only if enrolment
   must go through an explicit CONNECT proxy (see below);
   environment proxy variables are always ignored.
3. **(Optional) create the identity now:**
   `sealrun identity init`. Enrolment will ensure the identity
   anyway — creating `machine_id` + keypair on first install if
   absent, reusing them forever after. The agent's clock must be
   approximately correct (certificate and `server_time` checks
   depend on it; the agent never sets its clock from the server).
4. **Obtain a fresh token** from the administrator/server side
   (generation is not this binary's job) and deliver it by file
   (`0600`) or pipe, e.g.:

   ```sh
   sealrun enrol --token-file /run/secrets/sealrun-enrol-token \
     --config /etc/sealrun/config.yaml
   # or:  printf '%s' "$TOKEN" | sealrun enrol --token-stdin
   ```

5. **Check the result.** On success (exit 0) the artefacts in
   `<state>/enrolment/` are listed below and exactly one
   `enrolment_success` audit entry was written. Delete the token
   file (it is now consumed or burnt — treat either as consumed).
6. **On any failure**, read the `code` (stable reason codes, see
   the failure table). Most failures may have consumed the
   token: obtain a fresh one and re-run manually. `401`/`409`
   messages stay generic on purpose (no invalid/expired/replayed
   oracle). For `429`, the message surfaces a plain-integer
   `Retry-After` when present.

### Re-enrolment and identity reset (honest limits)

- Already enrolled + no `--force-reenrol`: refused
  (`enrolment_rejected`, exit 3) **before** any network use; the
  token is not even read, and artefacts are byte-identical
  afterwards.
- `--force-reenrol` requires a fresh valid token and runs the
  full flow, **reusing** `machine_id` and the keypair — it is
  certificate/trust renewal for the same machine, never an
  identity reset, and never a way to evade server policy (a
  server `409` stays `enrolment_rejected`). New artefacts are
  staged and validated before the swap; a failed attempt leaves
  the old enrolment fully intact.
- There is no identity reset in the agent. Changing `machine_id`
  means an administrator, outside the agent's commands, removes
  identity + enrolment while the machine is unenrolled from the
  server's perspective and re-provisions everything; the old
  server-side machine record is orphaned and must be handled by
  the enrolment process server-side.
- `--force-reenrol --fresh-key` (issue #45 amendment F) is the
  terminal-state recovery for a revoked machine certificate:
  it generates a **fresh identity key pair** presenting the same
  `machine_id`, commits it through the identity generation
  machinery (destroying the quarantined key, never an overlap),
  records the revocation first-seen marker at enrolment
  (amendment C), and clears the revocation terminal flag after
  the fresh certificate commits. Without `--fresh-key` the
  merged reuse behaviour above is unchanged.
- An expired client certificate is likewise handled by
  `--force-reenrol` in phase 2 (renewal, rotation and
  CRL/OCSP revocation checking are phase 3).

## What happens, in order

Implemented order (fail-closed at every step):

1. Load config (`config_missing`/`config_invalid` → failure;
   audited as `enrolment_failure` when a state directory is
   known without the config — the `--state-dir` flag, or the OS
   default when the default config is simply missing. No
   directory is guessed for a present-but-invalid config; that
   documented interpretation is the one place the audit path
   cannot be derived. No identity creation, no network.)
2. **Open the audit log** (`<state>/audit.log`, v0.1
   limits/rotation, state dir created `0700` if absent) and
   verify it before any network use — and before recovery,
   identity creation or token reading. If it cannot be opened:
   `audit_unavailable`, exit 3, no network, token not read — an
   enrolment that cannot be audited must not happen. (This
   takes precedence over the already-enrolled/corrupt checks
   below when the log is unavailable: no entry can be written
   either way, and the CLI says so.) From here, every outcome
   writes exactly one audit entry.
3. Crash recovery of staging/previous directories (below), then
   check existing enrolment: valid + no `--force-reenrol` →
   `enrolment_rejected`; corrupt/partial → `identity_invalid`
   (no repair). With `--force-reenrol`, a corrupt enrolment
   bound to a valid identity may be replaced by the swap below
   (the documented administrator recovery); a missing/invalid
   identity still fails closed, because the identity is reused,
   never regenerated.
4. Ensure identity (`identity.Ensure`): create if absent, reuse
   if present, `identity_invalid` if partial/corrupt.
5. Read and shape-validate the token (above).
6. Build the CSR: PKCS#10, Ed25519, CN exactly `machine_id`,
   single SAN URI `urn:sealrun:machine:<machine_id>`, no other
   SANs or extensions beyond the SAN. (Failure is a local
   exit-1 audited failure; no network.)
7. One pinned-TLS `POST {server.url}/v1/enrol` (see below),
   body exactly `{protocol_version:"1", machine_id, csr_pem,
   agent_version, platform, arch}` — no hostname, inventory or
   policy — `Content-Type: application/json`, body ≤ 16 KiB,
   timeout from `polling.request_timeout_seconds`, redirects
   not followed, no compression.
8. Map the status and, on `201`, validate the response
   exhaustively (below). On any failure nothing is persisted;
   the identity is retained.
9. Persist atomically (below), then audit `enrolment_success`,
   then print the success JSON. If persistence fails before the
   swap, exit 1 audited failure with no half-enrolled state
   visible. If the success audit write itself fails after
   persistence, the CLI reports `audit_unavailable` exit 1 and
   says plainly that artefacts were persisted but could not be
   audited — never an audited success (a re-run without
   `--force-reenrol` then correctly refuses as already enrolled).

### TLS trust bootstrap (the security core)

- TLS 1.2 minimum (1.3 preferred), ALPN `http/1.1` only, no
  session tickets/resumption shortcuts on the single connection.
- The presented chain must contain a CA certificate whose DER
  SHA-256 equals `server.ca_fingerprint`, and the leaf must
  verify to a root pool containing **only** that CA with
  standard expiry, `serverAuth` EKU and SAN/hostname checks
  against the `server.url` hostname (DNS or IP SAN as
  appropriate). Mechanically this uses a `VerifyConnection`
  hook (Go requires `InsecureSkipVerify` as the enabling
  mechanism for a custom verifier; it is **not** the final
  state — the hook performs the full chain/SAN/expiry
  verification itself on every connection and fails closed, and
  tests prove each check can fail). There is no TOFU, no
  public-CA/system-pool fallback for the origin, no plaintext
  and no prompt to accept a mismatch. Any chain/SAN/expiry/
  fingerprint failure is `server_untrusted`, exit 3, audited,
  and the server **never receives the `Authorization` header**
  (TLS fails before HTTP; proven by fixture tests).
- Proxy: only explicit `proxy_url` from config. `http` proxies
  are CONNECT tunnels with end-to-end origin TLS (the proxy
  sees only the CONNECT target — no plaintext, no token, no
  trust). An `https` proxy's own TLS is validated for the proxy
  hostname only (system roots for the proxy alone; origin
  pinning is unchanged). Environment proxy variables
  (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`, any case) are never
  consulted. A proxy/CONNECT failure is a transport failure
  (exit 1) and **never** falls back to a direct connection;
  TLS validation failure through the tunnel is
  `server_untrusted` as usual.

### Response validation (pinned order, first failure wins)

Body ≤ 32 KiB enforced before parsing; `Content-Type:
application/json` (optional `charset=utf-8` only); strict JSON
(unknown fields, duplicate keys and trailing data rejected);
statuses: `201` proceeds, `400`/`401`/`409` →
`enrolment_rejected` exit 3 with a generic message, `429` →
transport failure exit 1 (Retry-After surfaced when a plain
integer), `5xx`, `3xx` and any other status → transport failure
exit 1. Error bodies are never trusted beyond that mapping.

On `201`, in order, all `enrolment_rejected` exit 3 unless named:

1. Schema: exactly the eight pinned fields, `protocol_version`
   `"1"`, UUIDv4 `machine_id`, RFC 3339 UTC timestamps,
   canonical padded base64, 64-lowercase-hex key id. (A field
   attempting catalogue-key delivery fails here.)
2. `machine_id` equals this machine's ID.
3. `ca_bundle_pem`: 1..8 PEM `CERTIFICATE` blocks, each a CA
   (`IsCA`, `KeyUsageCertSign`), total ≤ 24 KiB, and containing
   the configured-fingerprint CA — absence is `server_untrusted`.
4. `client_certificate_pem`: exactly one certificate chaining
   to the bundle (`ExtKeyUsageClientAuth`), public key equal to
   the identity key, CN exactly `machine_id`, SAN URI exactly
   `urn:sealrun:machine:<machine_id>` and no other SANs, valid
   within a 120 s clock-skew allowance, and
   `certificate_not_after` equal to the certificate `NotAfter`.
5. `job_signing_public_key` decodes to exactly 32 bytes and
   `job_signing_key_id` equals its lowercase-hex SHA-256. This
   key is pinned locally as the bounded job-signing root (spec
   §7 rationale): its compromise can only trigger
   catalogue+policy-authorised read-only commands. No fallback
   key and no silent later replacement.
6. `server_time` within ±24 h of local time (the agent never
   sets its clock from it; the message says to check the machine
   clock). The catalogue trust anchor is explicitly unchanged:
   validation reads no catalogue/policy/trust files and
   persistence writes none.

## Persisted artefacts (exact layout, consumed verbatim later)

```text
<state>/enrolment/
  enrolment.json     metadata (below)
  client.crt         PEM client certificate (LF-normalised)
  ca-bundle.pem      PEM CA bundle (LF-normalised)
```

`enrolment.json` has exactly the seven static fields
`protocol_version`, `machine_id`, `server_url` and
`ca_fingerprint` (as configured at enrolment),
`job_signing_public_key` (base64 raw 32-byte key — the single
source; there is no separate `.pub` file),
`job_signing_key_id` and `enrolled_at` (RFC 3339 UTC local
time at persistence). Identity generation and the
certificate window live in `identity/current.json`
(issue #44 amendment C; see [`docs/key-rotation.md`](key-rotation.md)):
the reader still accepts the legacy nine-field form, whose
`machine_fingerprint` / `certificate_not_after` are
format-validated and binding-checked only while
`current.json` is absent. Later issues load and re-validate
it on every use; a tampered file is `identity_invalid` there
and on re-enrolment checks here.
Permissions on Linux: `enrolment/` `0700`, files `0600`. On
Windows permissions are best-effort filesystem defaults and ACL
hardening is deferred to phase-3 packaging — not claimed here.

Atomicity: all three files are written into
`<state>/enrolment.staging-<random>` (`0700`, same filesystem),
each fsynced, the staging dir fsynced, then renamed to
`enrolment/` and the state dir fsynced. A complete
`enrolment/enrolment.json` defines "enrolled"; staging dirs are
never read as state. Crash recovery at `sealrun enrol` startup
(and only there): leftover staging dirs are removed (enrolment
did not happen, or the existing enrolment stands); if
`enrolment/` exists, `enrolment.previous-*` leftovers are
removed; if `enrolment/` is missing and exactly one previous
dir exists it is renamed back (crash mid-swap; more than one is
`identity_invalid`). Removal is limited to those exact prefixes
inside the state dir. Partial/corrupt `enrolment/` (missing or
extra files, malformed JSON, fingerprint or cert/key mismatch)
is `identity_invalid`, fail-closed, never auto-repaired or
auto-deleted — inspect first, then `--force-reenrol` (valid
identity) or manual removal while unenrolled server-side.

## Audit (extended)

The JSONL audit schema is version 2 with the phase-3 hash chain; enrolment adds no fields;
the `event` enum gains exactly `enrolment_success` and
`enrolment_failure` (see [`docs/audit-log.md`](audit-log.md)).
Enrolment entries carry `job_id: ""`, `command_id: ""`,
`catalogue_version: 0`, `signer_key_id: ""`,
`parameter_names: []`, `parameters_sha256: ""`, status
`"success"` for success and `"rejected"` (trust/config/
identity/token/response refusal) or `"failed"` (transport/local
I/O) for failure, the exact registry `reason_code` (`""` only
on success; transport/local failures use `enrolment_rejected`
with status `"failed"` so status distinguishes refusal from
incompletion, while the CLI message carries the human
distinction), matching `exit_code`, measured `duration_ms`, and
the usual `agent_version`/`ts`. Exactly one entry per invocation
past audit-open — the single pinned exception to "transport
failures are not rejections", which governs daemon polling: a
one-shot administrator-invoked attempt is always audited once.
Token, CSR, certificate contents, job-key bytes and response
bodies never appear in audit entries.

## Failure table (mirrored by tests row for row)

| Failure | Code | Exit | Network? | Token consumed? | Artefacts | Audit (event/status/reason) |
|---|---|---:|---|---|---|---|
| Config missing/invalid | `config_missing`/`config_invalid` | 3 | no | no | none | `enrolment_failure`/`rejected`/the config code, when a state dir is known without the config (see step 1); otherwise no entry |
| Already enrolled, no flag | `enrolment_rejected` | 3 | no | no | existing untouched | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Corrupt identity/enrolment | `identity_invalid` | 3 | no | no | untouched, no repair | `enrolment_failure`/`rejected`/`identity_invalid` |
| Audit unavailable | `audit_unavailable` | 3 | no | no | none | no entry (log cannot be opened) |
| Malformed token shape | `enrolment_rejected` | 3 | no | no | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Local preparation failure (CSR/platform/config form) | `enrolment_rejected` (or `config_invalid` exit 3 for config form) | 1 (3) | no | no | none | `enrolment_failure`/`failed`/`enrolment_rejected` (`rejected`/`config_invalid` for the config form) |
| Wrong CA fingerprint / SAN / chain / expired server cert | `server_untrusted` | 3 | TLS only | no (never sent) | none | `enrolment_failure`/`rejected`/`server_untrusted` |
| Bad/expired/replayed token (401) | `enrolment_rejected` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Server 409 already enrolled | `enrolment_rejected` | 3 | yes | possibly | existing untouched | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Server 400 | `enrolment_rejected` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Malformed/oversized/unknown-field response (incl. catalogue-key delivery) | `enrolment_rejected` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Bundle missing configured CA | `server_untrusted` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`server_untrusted` |
| Cert wrong machine/key/SAN/expired | `enrolment_rejected` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Job-key fingerprint mismatch | `enrolment_rejected` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| Server time skew > 24 h | `enrolment_rejected` | 3 | yes | possibly | none | `enrolment_failure`/`rejected`/`enrolment_rejected` |
| DNS/TCP/proxy/timeout/5xx/429/3xx | `enrolment_rejected` (status `failed`) | 1 | attempted | unknown | none / old intact | `enrolment_failure`/`failed`/`enrolment_rejected` |
| Persistence I/O failure | `enrolment_rejected` (status `failed`) | 1 | yes | possibly | no half-state visible | `enrolment_failure`/`failed`/`enrolment_rejected` |
| Success audit write failure | `audit_unavailable` | 1 | yes | yes | persisted, stated plainly | no successful entry (write failed) |

## What does not exist yet

After enrolment the process exits. `sealrun serve` presents the
stored certificate for heartbeat only (see
[`docs/transport.md`](transport.md)); there is still no catalogue
synchronisation, job polling/execution or result transmission,
no `status` command, no renewal/rotation/revocation
(CRL/OCSP) or expiry monitoring beyond the serve loop's
fail-closed expiry check, no job-signing-key rotation,
no CA-bundle update flow, no server implementation in this
repository, no token generation/storage by the agent, and no
interactive token prompt. Policy, catalogue and trust files are
never read, written or replaced by enrolment. The agent remains
unprivileged and shell-free (`os/exec` appears nowhere in the
enrol package), outbound-only by construction with exactly one
connection. Windows ACL hardening for the enrolment artefacts
is phase-3 packaging, stated honestly rather than claimed.
