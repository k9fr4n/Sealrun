# mTLS transport and heartbeat (`sealrun serve`)

> **Status: heartbeat + catalogue sync.** `sealrun serve` runs a
> foreground daemon that heartbeats to the configured server over
> mTLS (`POST /v1/heartbeat`) and synchronises its signed catalogue
> beside the heartbeat loop (see
> [`docs/catalogue-sync.md`](catalogue-sync.md)). **It still does
> not poll for jobs, execute anything from the network, or transmit
> results yet**, and **nothing in this repository is deployable**:
> no server implementation exists here (the `httptest` fixtures in
> tests are test-only and never shipped). Job retrieval will
> travel over this same transport in a later phase-2 issue.
> Certificate renewal in phase 2 is explicit
> re-enrolment (`sealrun enrol --force-reenrol`); there is no
> rotation, revocation checking, service packaging or Windows ACL
> hardening yet (phase 3).

Referenced security context: threat model §1 (the promise), §3.4
(approximately correct clock), §4.1 (compromised server), §4.2
(network attacker — mTLS authenticates both ends, but **the
transport is never a source of trust**: every catalogue and every
job is verified cryptographically independently of the channel),
§5 (accepted residual powers, including metadata observation —
the heartbeat announces the minimum); ADR 0002 (separate trust
roots) and ADR 0003 (unprivileged agent, never SYSTEM/root).
Wire format: [`spec/protocol/`](../spec/protocol/README.md) §1–2,
§5, §9–11. Configuration and enrolment artefacts:
[`docs/configuration.md`](configuration.md),
[`docs/enrolment.md`](enrolment.md).

A successful mTLS handshake authenticates the channel; it
authorises **nothing**. No command, catalogue or job becomes
trustworthy because it arrived over this transport.

## Command and startup

```text
sealrun serve [--config PATH]
```

- Foreground only. `--config` is the only flag; the default is the
  pinned OS configuration location. Unknown flags, duplicated
  flags, extra positional arguments and missing flag values are
  usage errors (exit 2, usage on stderr). `sealrun serve --help`
  prints usage and exits 0 reading no files. Stdout stays empty;
  lifecycle lines go to stderr.
- Startup is fail-closed, in this exact order, with **no network
  activity** until the last step:

  | Step | Failure | Reason | Exit |
  |---|---|---|---:|
  | 1. Load configuration (`config.Load`) | missing / invalid | `config_missing` / `config_invalid` | 3 |
  | 2. Load identity, then re-validate enrolment material (client certificate, CA bundle, `enrolment.json`) | missing | `identity_missing` | 3 |
  | | malformed, mismatched, tampered or expired | `identity_invalid` | 3 |
  | 3. Open the audit log (`<state>/audit.log`, v0.1 rules) and verify it writable | unavailable | `audit_unavailable` | 3 |
  | 4. Build the mTLS client (pinned profile below) | construction error | its reason code | 3 |
  | 5. Enter the loop; **first heartbeat immediately** | — | — | — |

  Refusals in steps 1–2 happen before the audit log is open, so
  they are reported on stderr with their reason code only (the
  single pinned exception to audit-once). There is no anonymous
  mode, no plaintext fallback and never implicit enrolment: a
  machine that has not enrolled does not start `serve`.

- Signals: `SIGINT`/`SIGTERM` on Linux, `os.Interrupt`/`SIGTERM`
  on Windows. The first signal cancels the loop; an in-flight
  heartbeat may finish or hits a 5-second grace deadline, idle
  connections close, the audit log closes, exit 0. A second signal
  during grace exits 1 immediately. Windows service control
  handling is phase-3 packaging.
- Exit codes: `0` clean shutdown, `1` internal error or forced
  second-signal shutdown, `2` usage error, `3` startup refusal or
  mid-run client-certificate expiry. No other codes.
- The agent opens **no listening socket** in any mode: no HTTP
  server, health endpoint, metrics endpoint or debug port, ever.
  It also writes no PID file and installs nothing.

## TLS profile (exact)

The client is built explicitly; `http.DefaultTransport` is never
used. `InsecureSkipVerify` is `false` unconditionally — no
configuration option, flag or build tag can set it (it is not a
configuration field at all).

| Setting | Pinned value |
|---|---|
| `MinVersion` / `MaxVersion` | TLS 1.2 / TLS 1.3 (preferred by negotiation) |
| `CipherSuites` (TLS 1.2) | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` — ECDHE + AEAD only |
| `CurvePreferences` | `X25519`, `CurveP256`, `CurveP384`, in that order |
| `Renegotiation` | `RenegotiateNever` |
| `RootCAs` | fresh pool containing **only** the pinned enrolment CA bundle; never nil/system |
| `ServerName` | the `server.url` hostname only, never derived from redirects, proxy responses or server values |
| `Certificates` | exactly one: the enrolment client certificate + local identity key |
| `NextProtos` | `["http/1.1"]` only (no HTTP/2, no WebSocket) |
| `ClientSessionCache` / `SessionTicketsDisabled` | `nil` / `true` — no resumption; every connection revalidates fully |
| `VerifyConnection` | additional hook enforcing exact SAN, validity window and EKU (below) on top of standard verification; after chain/SAN pass, the shared serial-revocation gate (issue #45 amendment E) refuses a revoked server serial as `certificate_revoked`, audited once per transition |

Server validation — any failure is `server_untrusted`:

1. The chain builds to the pinned CA bundle and nowhere else. A
   public-CA chain, however valid publicly, is untrusted.
2. The leaf is currently valid on the local clock (no grace).
3. The leaf carries a DNS SAN **exactly** equal to the `server.url`
   hostname (case-insensitive, exact label match). Wildcards are
   not accepted: `*.example.net` does not match
   `agent.example.net`. An IP-literal hostname requires an exactly
   matching IP SAN. CN-only certificates are untrusted.
4. EKU: when present, it must include `serverAuth`. A leaf with no
   EKU extension is accepted exactly as the pinned CA issued it
   (documented honestly; inventing stricter rules than the
   enrolment CA issues would be unimplementable).
5. Redirects are never followed (see classification below).

Client certificate: loaded and validated once at startup
(binding to the identity key, CN, SAN URI and chain are all
re-checked against `enrolment.json` on every start). The validity
window is checked at startup and **before every heartbeat
attempt**. An expired or not-yet-valid client certificate stops
the loop: one `identity_invalid` audit entry, a stderr line, exit
3 — no retry, no re-enrolment by itself, no fallback. Recovery is
explicit re-enrolment. The private key is held in memory only;
it is never logged or sent.

## HTTP profile (exact)

Explicit `http.Transport`: dial `10s` timeout / `30s` keep-alive,
TLS handshake `10s`, response header `15s`, expect-continue `1s`,
idle-conn `90s`, `MaxIdleConns`/`PerHost` `2/2`,
`MaxConnsPerHost` `2`, `ForceAttemptHTTP2=false` with an empty
non-nil `TLSNextProto` (HTTP/2 never negotiated), compression
disabled. `Proxy` is nil unconditionally (environment proxy
variables are never read — the dialer below is the only path).

Per call: whole-request deadline from
`polling.request_timeout_seconds`; request and response caps are
parameters of every call, enforced with `io.LimitReader(cap+1)`
while reading. Requests carrying a body send exactly
`Content-Type: application/json`. Responses must carry
`application/json` with at most `charset=utf-8`; anything else is
a protocol violation. Bodies are strictly decoded JSON (unknown
fields, duplicate keys, trailing data and null-for-required are
all rejected). The request header set is closed: `Content-Type`,
`Accept: application/json`, `User-Agent: sealrun/<version>`,
`X-Request-Id: <uuidv4>`, plus only a later issue's pinned
conditional header. No header ever carries a token or secret.

## Proxy handling

`proxy_url` from configuration only; `HTTP_PROXY`/`HTTPS_PROXY`/
`NO_PROXY` (any case) are ignored — proven by test. `http` and
`https` proxies are supported (userinfo is `config_invalid` — no
credentials at rest, no authenticated proxies in phase 2). The
agent sends `CONNECT` for the configured origin host:port (10s
dial, 16 KiB response-head cap, non-200 is a transport failure)
and then runs the full pinned TLS handshake end-to-end through
the tunnel with `ServerName` still the `server.url` hostname: the
proxy sees only the CONNECT target and cannot impersonate the
server. For an `https` proxy, TLS *to the proxy* is validated
against the system roots for the proxy hostname only (the proxy
is administrator-configured local infrastructure); that validation
never extends to the origin. When a proxy is configured, direct
dialling is forbidden — failing closed through the proxy is
correct, silently bypassing it would be a configuration
violation. There are no `NO_PROXY`-style bypass lists.

## Error classification (exact)

Every transport failure is one of three kinds (typed errors in
`errors.go`; classification is structural — `errors.As` against
`x509`/`tls.CertificateVerificationError` — never error-text
matching outside that file):

| Kind | Covers | Consequence |
|---|---|---|
| Transport failure | DNS, refused/reset, dial/handshake/header timeouts, proxy CONNECT failure, HTTP 429/5xx/401/403, truncated body, redirects (3xx), oversized bodies (refused unparsed) | Backoff; **no audit entry** |
| Untrusted server | Any server-validation failure (wrong CA, SAN/CN/IP mismatch, expired or not-yet-valid leaf, EKU excluding `serverAuth`, certificate-validation TLS failure) | Connection refused; **exactly one** `server_untrusted` audit entry per attempt; backoff |
| Protocol violation | Wrong `Content-Type`, malformed/non-strict JSON, unknown fields, wrong `protocol_version`, wrong field types, unexpected status (other 4xx, non-200 2xx) | Backoff; no audit entry; **no local state change** |

`Retry-After` is honoured only on `429`, only in its plain-integer
seconds form, clamped to 30..300s, and replaces one computed delay
(the failure counter still increments). Absent or malformed
(including the HTTP-date form) falls back to normal backoff.

## Heartbeat payload (exact fields only)

`POST /v1/heartbeat`, request and response each capped at 16 KiB.
Request — exactly these fields, no others:

| Field | Value |
|---|---|
| `protocol_version` | `"1"` |
| `machine_id` | enrolment UUIDv4 (matches the client certificate) |
| `agent_version` | `buildinfo.Version`, verbatim |
| `catalogue_version` | last accepted catalogue version via the status provider, else `0` (hint only) |
| `uptime_seconds` | whole seconds since this `serve` process started (monotonic, never OS uptime) |
| `jobs` | `completed_total` / `rejected_total` / `failed_total` since process start (zero in this issue: no jobs run yet) |
| `capabilities` | sorted: `heartbeat.v1`, `renewal.v1`, `trust-rotation.v1`, `revocation.v1`, `signed-update.v1`, `operator-authorisation.v1` only when advertised, and the platform, architecture and command capabilities of [command contracts](command-contracts.md) |
| `trust_bundle_versions` | object with exactly `catalogue`, `job_signing`, `operator`, `update`, `ca` unsigned integers: accepted bundle versions per role, `0` while only bootstrap trust exists (issue #44 amendment H) |
| `agent_build_number` | monotonic release build counter encoded from `agent_version`, `0` for development builds (signed-update amendment F) |
| `update_outcome` | last signed-update outcome: exactly one of `none`, `staged`, `held`, `installing`, `committed`, `rolled_back`, `failed`, `rejected` (amendment F) |
| `sent_at` | RFC 3339 UTC, second precision (informational; the agent never adjusts its clock from the server) |
| `operations` | phase 4B: exactly `{active, unacked_terminal}` bounded counters, present **only after** the server opt-in below; absent before opt-in so the request stays byte-identical to the pre-4B.1 shape |

Nothing else is sent: no hostname, IPs, OS version, parameters,
secrets or enrolment token. Only the coarse platform and
architecture appear, as capabilities.

Response — exactly `protocol_version` and `server_time`
(required), plus optional `next_heartbeat_seconds`,
`catalogue_version`, `jobs_available`,
`trust_bundle_versions`, `revocation_versions`,
`update_hint`, `events_v1`, `operations_v1`. Rules:

- `protocol_version` must be `"1"`; anything else is a protocol
  violation. Unknown fields, duplicates, wrong types, nulls and
  trailing data reject the whole response — partial acceptance is
  forbidden.
- `server_time` skew beyond ±300s is recorded as a degraded
  status with one stderr warning; it is never a rejection, never
  an audit entry, and never feeds certificate or expiry decisions.
- `next_heartbeat_seconds`, when present, is clamped to 30..300s
  regardless of configuration, then ±10% jitter is applied. A
  negative or non-integer hint is a protocol violation. Absent
  means the configured `polling.heartbeat_interval_seconds`.
- `catalogue_version` is consumed by the catalogue sync loop:
  a hint above the snapshot version triggers a bounded sync
  attempt (60-second minimum trigger interval; see
  `catalogue-sync.md`); a hint at or below the local version
  triggers nothing and is never obeyed as a downgrade.
  `jobs_available` is recorded in the in-memory status and
  otherwise ignored until the job issue consumes it with its own
  bounds.
- `trust_bundle_versions`, when present, must be the exact
  five-role unsigned object or the whole response is a
  protocol violation. A hint above the accepted version
  triggers a clamped trust-anchor fetch (never trusted as
  trust itself); absent means an older server and no hint.
  Certificate renewal is additionally checked before any
  heartbeat once due (see `docs/key-rotation.md`).
- `update_hint`, when present, is exactly `build_number`
  (`1..999999999`) and `manifest_sha256` (64 lowercase hex) —
  never a URL. It is advisory only: at most one clamped
  fetch-and-verify attempt (≤1 per 300 s, above the local
  high-water mark), and a fetched manifest with a different
  payload hash is rejected (see `docs/update.md`). A null or
  malformed hint rejects the whole response.

- `operations_v1` (optional boolean, phase 4B amendment A): the
  server opt-in for `POST /v1/operations`, an exact mirror of
  `events_v1`. Present-and-true is opt-in; absent or false is
  no opt-in; any other JSON type rejects the whole response.
  Only after opt-in does the agent announce the `operations.v1`
  capability, carry the `operations` counters, and deliver
  signed update batches; withdrawal pauses delivery and blocks
  new long admissions while admitted operations finish locally.
  The server sends the field only to 4B.1-or-later agents (a
  pre-4B.1 strict parser would reject the whole response). The
  signal grants no authority. See
  [`docs/long-operations.md`](long-operations.md) and the
  protocol specification §8a.

Status is memory-only: no status file, no inbound endpoint.
Operators read transitions from stderr (below).

## Signed-update streaming download

Update artefacts are never buffered in memory: the transport
streams response bodies directly to staging files while
hashing. Two modes exist, decided by local configuration
only. The mTLS mode reuses the pinned client exactly
(redirects never followed) against `GET
/v1/update/manifest.json` and `GET /v1/update/<relative-url>`.
The base-URL mode (`update.base_url`) uses its own explicit
TLS profile (TLS 1.2+, the same ECDHE+AEAD suites and curves,
system roots, no client certificate, ALPN `http/1.1`, the
configured CONNECT proxy only) and follows at most 3
redirects that stay HTTPS, same host/port, and under the
configured base path. Bounds: manifest 256 KiB / 30 s;
artefacts exactly the declared `size_bytes` (at most
128 MiB, aborted mid-stream past the bound) / 600 s;
content types exactly `application/json` (manifest, charset
allowed) and `application/octet-stream` (artefacts). TLS
authenticates the channel, never the update.

## Backoff (exact, shared with later loops)

Nominal delay for consecutive failure *n* (1-based):
`min(backoff_max, backoff_initial × 2^(n−1))` from
`polling.backoff_initial_seconds` / `polling.backoff_max_seconds`
— at the defaults (5s, 300s): 5, 10, 20, 40, 80, 160, 300, 300…
Actual delay is uniform in `[nominal/2, nominal]` (full jitter,
`crypto/rand` in production, injectable in tests). Success resets
that loop's counter; each loop owns its counter. A clamped
`Retry-After` replaces one delay. There is no permanent give-up:
the agent keeps trying at the cap until it succeeds or is stopped.
Timers are monotonic (`time.Timer`).

## Audit behaviour

The JSONL audit schema is version 2 with the phase-3 hash chain (see
[`docs/audit-log.md`](audit-log.md)); transport adds no fields. Transport refusal entries
are `event: "rejection"`, `status: "rejected"`, `exit_code: 3`,
with `job_id: ""`, `command_id: ""`, `catalogue_version: 0`,
`signer_key_id: ""`, `parameter_names: []`,
`parameters_sha256: ""`, measured `duration_ms`, and
`reason_code` `server_untrusted` (once per refused attempt) or
`identity_invalid` (once, when the client certificate expires
mid-run, then exit 3). Catalogue sync refusals use the same empty
shape for their six codes (see `docs/catalogue-sync.md`). The
audit writer accepts this empty shape for exactly those eight
reason codes; every other rejection keeps the v0.1 non-empty
rule (see `docs/audit-log.md`). Transport
failures, protocol violations and successful heartbeats write
**no** entries — asserted by counting audit lines in tests.

## Operator-visible failure modes

Stderr carries one line per lifecycle event or transition only;
steady-state successes are not logged. Lines are fixed templates
carrying only the configured server name, the fixed detail token
and the reason code — never secrets, tokens, parameter values,
certificate material or response bodies.

| Line | Meaning | Operator action |
|---|---|---|
| `started (server <host>, heartbeat only)` / `started (server <host>, heartbeat and catalogue sync)` | Loop entered with an immediate first heartbeat (and, when wired, catalogue startup load + immediate first sync) | — |
| `heartbeat degraded (<kind>)` | First failure of a run (transport / protocol violation / untrusted) | Check reachability, clock, and server identity if untrusted repeats |
| `server_untrusted (server <host>, <detail>)` | Per refused attempt; detail is a fixed token (`san-mismatch`, `certificate-chain`, `certificate-expired`, …) | The presented chain/name/expiry does not match the pinned bundle — investigate DNS/proxy/server provisioning; do not widen trust |
| `clock skew beyond 300s (degraded)` | `server_time` skew beyond ±300s (transition only) | Fix the machine clock (`chronyc`/NTP); certificate checks depend on it |
| `heartbeat recovered` | Success after failures | — |
| `identity_invalid (client certificate expired or not yet valid)` | Mid-run expiry; loop has stopped with exit 3 and one audit entry | Re-enrol explicitly (`sealrun enrol --force-reenrol`) |
| `audit_unavailable …` | A required refusal entry could not be written; loop stopped | Repair state-directory permissions/disk, then restart |
| `shutting down` | Clean signal shutdown | — |

Startup refusals print as
`sealrun serve: <reason_code>: <message>` on stderr, exit 3, no
stdout, no network.
