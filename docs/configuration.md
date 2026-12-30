# Agent configuration and machine identity

> **Status: local configuration and identity (plus enrolment).**
> This document describes the agent configuration file and the
> machine identity implemented for phase 2 (protocol v1
> specification in [`spec/protocol/`](../spec/protocol/README.md)).
> The agent can validate its configuration and generate/load its
> machine identity locally, enrol once via `sealrun enrol`
> ([`docs/enrolment.md`](enrolment.md)), and heartbeat via
> `sealrun serve` ([`docs/transport.md`](transport.md)), which
> consume exactly the `config.Load` loading, the
> `identity.Ensure`/`identity.Load` API and the file layout pinned
> here. **There is still no catalogue sync or job polling, no
> server exists, and nothing in this repository is deployable.**

Referenced security context: threat model §2 (local private keys and
local policy/state as assets), §3.5 (the local administrator who
writes policy/config is trusted), §4.5 (a non-privileged local user
must not read the machine private key or modify policy/state), §5
(metadata minimisation; polling bounds also bound request rate), §6
(persistent state is never silently reset), ADR 0002 (the machine
identity is none of the four trust roots and grants no signing
authority over commands) and ADR 0003 (unprivileged agent; sensitive
files belong to the service account).

## File locations

| | Config file | State dir | Identity dir | Enrolment dir |
|---|---|---|---|---|
| Windows | `%ProgramData%\Sealrun\config.yaml` | `%ProgramData%\Sealrun\state\` | `<state>\identity\` | `<state>\enrolment\` |
| Linux | `/etc/sealrun/config.yaml` | `/var/lib/sealrun/` | `<state>/identity/` | `<state>/enrolment/` |

- The enrolment directory *name* was pinned here so the enrolment
  issue did not invent a variant. This issue creates nothing
  there; `sealrun enrol` creates `<state>/enrolment/` atomically
  (see [`docs/enrolment.md`](enrolment.md)).
- Identity and enrolment directories are always derived below the
  state directory. They are deliberately **not** separately
  configurable, so identity material cannot be scattered by config.
- Catalogue, policy and trust locations keep their v0.1 defaults and
  CLI flag overrides; they are not configuration fields.
- Unsupported operating systems (including darwin) fail closed. On
  Windows an unset, empty or non-absolute `ProgramData` fails
  closed; the agent never guesses `C:\ProgramData`. Reading
  `ProgramData` to locate the Windows default directories is the
  single operating-system-location exception to the
  no-environment-configuration rule below.

## Configuration file

The configuration file is YAML, strictly decoded with `yaml.v3`
(the sole external dependency, unchanged). It is **never
auto-created, auto-repaired or rewritten** by the agent: the local
administrator edits it with a text editor. Loading is fail-closed
and read-only:

- a missing file is `config_missing` (there is no built-in default
  server);
- an unreadable file, a directory in place of the file, an oversize
  file and every validation failure are `config_invalid`;
- rejection messages name the offending field or rule but contain
  no secret and no parameter values.

Strictness, enforced before any value is used (mirroring the v0.1
policy package):

- at most 64 KiB, enforced before parsing;
- unknown fields rejected at every nesting level — in particular
  there is no `insecure_skip_verify`, no `catalogue_key`, no
  `mode: operate`, no `agent.id`, no `catalog:`, no token field and
  no logging section;
- duplicate keys rejected;
- anchors, aliases, merge keys and explicit tags rejected;
- multiple YAML documents rejected;
- non-mapping top level rejected; invalid UTF-8 and UTF-8 BOM
  rejected.

### No environment-variable configuration, ever

No field comes from the environment. In particular `proxy_url`
unset means **no proxy**, even if `HTTPS_PROXY`, `HTTP_PROXY` or
`NO_PROXY` is set in the service environment, and no environment
variable can override the server URL, the CA fingerprint or the
state directory. A local user therefore cannot redirect the server,
proxy, state or trust anchor through the service environment
(threat model §4.5). The only environment read anywhere in this
area is the inherited OS-location exception: `ProgramData` on
Windows, used solely to locate default directories.

### Schema, defaults and bounds

```yaml
version: 1                      # required, integer, exactly 1
server:                         # required mapping
  url: https://sealrun.example.net        # required, see URL rules
  ca_fingerprint: "<64 lowercase hex>"    # required, see below
proxy_url: ""                   # optional, default "" (no proxy)
polling:                        # optional mapping; each field optional
  heartbeat_interval_seconds: 60          # default 60, bounds 10..3600
  job_poll_interval_seconds: 30           # default 30, bounds 5..3600
  catalogue_sync_interval_seconds: 300    # default 300, bounds 60..86400
  request_timeout_seconds: 30             # default 30, bounds 5..120
  backoff_initial_seconds: 5              # default 5, bounds 1..60
  backoff_max_seconds: 300                # default 300, bounds backoff_initial..3600
update:                         # optional mapping (signed update)
  mode: manual                  # default manual; or auto
  base_url: ""                  # default "" = mTLS courier; else https base URL
  pinned_build: 0               # default 0 = no pin; bounds 0..999999999
  health_window_seconds: 600    # default 600, bounds 180..3600
  check_interval_seconds: 3600  # default 3600, bounds 300..86400
paths:                          # optional mapping
  state_dir: ""                 # optional, default "" (OS default state dir)
```

| Field | Required | Default | Rules |
|---|---|---|---|
| `version` | yes | — | Integer, exactly `1`. `"1"` as a string, other integers, floats and absence are all invalid; there is no silent migration. |
| `server` | yes | — | Mapping with exactly `url` and `ca_fingerprint`; both required, no other keys. |
| `server.url` | yes | — | String, 1..2048 characters, absolute URL, scheme exactly `https`, non-empty host (DNS name or IP literal, port optional 1..65535), no userinfo, no query, no fragment, path empty or `/`. A configured base path would make the later `/v1/...` appends ambiguous and is rejected, not normalised. The hostname is what the server certificate SAN must match at enrolment; config validation does not resolve DNS. |
| `server.ca_fingerprint` | yes | — | String, exactly 64 lowercase hex characters (see provisioning below). Uppercase, colons, spaces, `sha256:` prefixes and wrong lengths are invalid: one canonical form only, compared by exact string equality. |
| `proxy_url` | no | `""` (no proxy) | When non-empty: absolute URL, scheme exactly `http` (CONNECT proxy; TLS remains end-to-end) or `https`, non-empty host, no userinfo (no credentials at rest in phase 2), no query, no fragment, path empty or `/`, 1..2048 characters. Explicit config only; environment proxy variables are never consulted. |
| `polling.heartbeat_interval_seconds` | no | 60 | Integer 10..3600. The 60 s default is a protocol pin. |
| `polling.job_poll_interval_seconds` | no | 30 | Integer 5..3600. The 30 s default is a protocol pin. |
| `polling.catalogue_sync_interval_seconds` | no | 300 | Integer 60..86400. |
| `polling.request_timeout_seconds` | no | 30 | Integer 5..120. |
| `polling.backoff_initial_seconds` | no | 5 | Integer 1..60. |
| `polling.backoff_max_seconds` | no | 300 | Integer, must be ≥ the *effective* `backoff_initial_seconds` (after defaults) and ≤ 3600. |
| `update.mode` | no | `manual` | String, exactly `manual` or `auto`. Local policy only: the server cannot read or set it, and no heartbeat, enrolment or catalogue payload carries it. The helper allowlist mirrors it independently (see the update guide). |
| `update.base_url` | no | `""` (mTLS courier mode) | When non-empty it must satisfy the signed-update base-URL validator: `https` only, host required, optional port, optional path prefix without trailing slash, no userinfo/query/fragment, at most 2048 bytes, path segments free of `.`/`..`/empty/backslash/percent-encoded separators. It selects the base-URL download mode (system-roots TLS profile, pinned proxy reuse); empty selects the pinned mTLS routes. |
| `update.pinned_build` | no | 0 | Integer 0..999999999; 0 means no pin. A manifest with a higher build is staged and reported but never installed until the pin is locally raised. |
| `update.health_window_seconds` | no | 600 | Integer 180..3600: the post-restart health-check window. |
| `update.check_interval_seconds` | no | 3600 | Integer 300..86400: periodic check interval, used only when `update.base_url` is set. |
| `paths.state_dir` | no | `""` = OS default state dir | When non-empty: absolute path per the running OS rules, at most 1024 characters, with no `..` component after cleaning (the cleaned form becomes the effective value). Relative paths are invalid and are never resolved against the working directory. |

Defaults apply per field when the `polling` mapping or an
individual field is absent. The bounds exist so a misconfiguration
cannot turn the agent into a request flood (threat model §5) or
effectively disable liveness. The heartbeat loop (`sealrun serve`)
consumes `heartbeat_interval_seconds`, `request_timeout_seconds`
and the two backoff bounds; the job-poll and catalogue-sync
intervals are consumed by their later issues.

There are no other fields — at any level. In particular there is no
`agent.id`/`agent.name` (identity is generated and persisted,
never configured: a configured ID could collide or be spoofed), no
`mode`, no `run_as`, no logging section, no TLS skip-verify switch
and no token field (the enrolment token is never stored in config).

### Provisioning `server.ca_fingerprint` out-of-band

`ca_fingerprint` is the SHA-256 fingerprint of the DER encoding of
the server CA root certificate, and it is the enrolment trust
anchor: the enrolment TLS chain must terminate at a CA with this
fingerprint, fail closed, with **no TOFU** (trust on first use) and
**no public-CA fallback** (protocol §4). Because this value decides
whom to trust before any connection exists, it must be provisioned
out-of-band by the administrator:

1. Obtain the server CA root certificate through a channel
   **independent of the server being enrolled to** — for example
   from the administrator's provisioning system or an
   out-of-band-delivered file. Never take the CA (or its
   fingerprint) from the server itself, and never accept a first
   connection's certificate as the anchor.
2. Compute the SHA-256 of the certificate's **DER** encoding, as
   lowercase hex. Hashing the PEM text is wrong. For example, with
   OpenSSL on a Unix-like shell:

   ```sh
   openssl x509 -in ca.pem -outform DER -out ca.der
   sha256sum ca.der   # prints lowercase hex
   ```

3. If the operator also publishes a fingerprint through another
   channel, compare the two independently before proceeding.
4. Write exactly those 64 lowercase hex characters into
   `server.ca_fingerprint` — no colons, no `sha256:` prefix, no
   uppercase.
5. Run `sealrun config validate`. It echoes the configured
   fingerprint (the administrator configured it and needs to verify
   provisioning) together with the effective `state_dir`, while
   never echoing `proxy_url` itself (only whether a proxy is
   configured).

### Proxy rule

Proxy use is the explicit optional `proxy_url` in this file only,
never `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`. The proxy is an HTTP
`CONNECT` tunnel (or its HTTPS equivalent): TLS remains end-to-end
through it, the proxy sees no plaintext and holds no trust.
Credentials in the proxy URL are out of phase 2 and rejected — a
password in config would be a secret at rest. The enrolment
client dials through this proxy with an end-to-end TLS CONNECT
tunnel (see [`docs/enrolment.md`](enrolment.md)); the later daemon
transport will consume the same rule.

### Config cannot widen policy or trust

Config can never widen local policy or replace catalogue trust
anchors. No field disables TLS verification, adds a CA, replaces
catalogue keys, changes `policy.yaml`, changes catalogue/trust
locations, or authorises sensitive operations. Unknown-field
rejection is the enforcement mechanism: an attempted
`insecure_skip_verify`, `catalogue_key` or `mode: operate` makes
the whole file `config_invalid`. Machine identity likewise cannot
be configured or spoofed via config: no `machine_id` field exists;
generation is local, random and persistent.

## CLI commands

Three local phase-2 subcommands exist in this document (plus the
v0.1 `run`; `sealrun enrol` is documented in
[`docs/enrolment.md`](enrolment.md)):

```text
sealrun config validate [--config PATH]
sealrun identity init  [--config PATH] [--state-dir PATH]
sealrun identity show  [--config PATH] [--state-dir PATH]
sealrun update check [--config PATH]
sealrun update status [--config PATH]
sealrun update export-revocation-mirror --output PATH [--config PATH]
```

The signed-update forms are documented in
[`docs/update.md`](update.md): `update check` runs one
foreground attempt (JSON outcome; exit `0`
committed/held/staged/no-update, `3` rejection, `1` transport
failure, `2` usage), `update status` is read-only, and
`update export-revocation-mirror` writes the helper mirror
file for the administrator ceremony (refusing to overwrite).

All three print exactly one JSON object on stdout,
newline-terminated, with nothing else on stdout and stderr empty
for outcomes. Exit codes: `0` success, `3` rejection
(`{"status":"rejected","error":{"code":"...","message":"..."}}`),
`2` usage error (stderr plus usage text, no JSON).

- `config validate` loads the config (default path or `--config`)
  and prints
  `{"status":"valid","server_url":"...","ca_fingerprint":"...","proxy_configured":false,"state_dir":"...","heartbeat_interval_seconds":60,"job_poll_interval_seconds":30}`.
  It creates no files and no identity; on `config_missing` /
  `config_invalid` it prints the rejected object and exits 3.
- `identity init` calls `identity.Ensure` and prints
  `{"status":"created"|"exists","machine_id":"...","fingerprint":"...","identity_dir":"..."}`,
  exit 0 for both. It is idempotent: a second run changes nothing
  and says `exists`. `identity_invalid` is a rejection, exit 3,
  with no writes.
- `identity show` is read-only (`identity.Load`) and prints
  `{"status":"present","machine_id":"...","fingerprint":"...","identity_dir":"..."}`,
  exit 0; `identity_missing` / `identity_invalid` are rejections,
  exit 3. It creates nothing, not even directories.
- Unknown subcommands, flags and extra arguments are usage errors
  (exit 2). `sealrun enrol` exists (see
  [`docs/enrolment.md`](enrolment.md)) and `sealrun serve` exists
  as a heartbeat-only foreground loop (see
  [`docs/transport.md`](transport.md)); `sealrun status` remains
  an unknown command (exit 2), reserved for a later issue and not
  stubbed. `help`/`--help`/`--version` still read no files and
  create nothing.

### State-directory resolution

Pinned once here and reused by the enrolment issue:

1. explicit `--state-dir` flag;
2. config `paths.state_dir` (the loaded config's effective
   `Paths.StateDir`);
3. the OS default state directory.

Details that follow from the pin: `--config` affects only where
config is read from; it never implies a state directory beside the
config file. When `--config` is given explicitly the config must
load or the command fails — even when `--state-dir` is also given,
an explicitly named broken config is never silently ignored. When
`--state-dir` is given without `--config`, the default config file
is not consulted at all. When neither flag nor `--config` is given,
a missing default config falls back to the OS default, while a
present-but-invalid default config fails closed instead of being
silently ignored.

## Machine identity

The identity lives in `<state>/identity/`. At creation it
consists of exactly two files:

| File | Content |
|---|---|
| `machine-id` | The `machine_id`: canonical lowercase UUIDv4 plus a single trailing LF, nothing else. |
| `identity.key` | The Ed25519 private key: one PEM block, type `PRIVATE KEY`, PKCS#8 DER, LF line endings, trailing newline. No passphrase. |

Since issue #44 (amendment C), on first `serve` start after
upgrade the legacy pair is migrated into a generation layout:
`machine-id` is unchanged, each generation `gen-<n>/` holds
`identity.key`, `client.crt` and `chain.pem`, and
`current.json` is the single atomic commit point naming the
active generation. While `current.json` is absent the legacy
pair above is read exactly as merged (dual-read window); the
legacy root `identity.key` is removed only after the migrated
generation verifies. See [`docs/key-rotation.md`](key-rotation.md).

There is no public-key file (the public key is always derived from
the private key, so the two can never disagree). Generation is local only:

- `machine_id` is a fresh UUIDv4 from `crypto/rand` (version and
  variant bits set per RFC 9562, lowercase hyphenated; no UUID
  dependency);
- the keypair comes from `crypto/ed25519.GenerateKey(crypto/rand)`;
- the fingerprint is the lowercase hex SHA-256 of the raw 32-byte
  public key — the same derivation as the catalogue `keyid`. This
  fingerprint later serves as the machine key's `keyid` for
  result-envelope signing; the private key itself never leaves the
  machine and is never printed by any command;
- generation happens only through the explicit `identity init`
  command or the `identity.Ensure` API the enrolment issue will
  call. Merely loading config or running `config validate` never
  creates identity material as a side effect. A randomness failure
  aborts generation before anything is written.

Persistence is atomic and crash-safe, mirroring v0.1 state
handling: each file is written to a temporary file in the same
directory (`<name>.tmp-*`), fsynced, renamed into place, and the
directory is fsynced where supported. **`identity.key` is written
before `machine-id`**; an identity is present only when both files
exist and validate together, so a crash between the two leaves a
partial identity — `identity_invalid`, never silently completed
with a new key or a new ID. Once created, `machine_id` never
changes for the life of the identity: re-running init, loading, or
later re-enrolling never regenerates it. This issue provides no
delete/reset command.

Leftover `<name>.tmp-*` files from an interrupted creation are
cleaned by `identity.Ensure` **only when no identity files
exist**; in every other state they are unexpected extra files and
the identity is `identity_invalid` with no writes.

### Permissions and the honest Windows ACL statement

On Linux, directories the agent creates are `0700` (state and
identity) and both identity files are `0600`, owned by the service
account (ADR 0003): a non-privileged local user must not read the
private key or modify identity material (threat model §4.5). The
key has no passphrase — file permissions and the service account
are the protection; passphrase handling would need a
secret-delivery design that phase 2 does not have, and it is
stated as such rather than papered over.

**Windows ACL hardening is delivered by the phase-3 Windows
packaging** ([`docs/windows-packaging.md`](windows-packaging.md)):
the MSI installs protected DACLs with exact ACE sets under
`%ProgramData%\Sealrun` (owner Administrators), agent state
grants Modify only to the `NT SERVICE\Sealrun` virtual account
(plus SYSTEM/Administrators), and provisioned files are set with
the documented `icacls` steps. That guarantee covers the packaged
service installation. A standalone foreground run outside the
packaged tree still gets only the filesystem defaults of wherever
its files live, and must be reviewed as such — do not read the
packaged guarantee across to an unpackaged directory. Linux
`0700`/`0600` enforcement is real and tested for the packaged
layout and the directories the agent itself creates.

### Load/Ensure states

| On-disk state | `Load` (show) | `Ensure` (init) |
|---|---|---|
| Neither file exists (identity dir may or may not exist) | `identity_missing` | create both atomically, `created=true` |
| Both exist and validate | return identity | return existing, `created=false`, no writes |
| Exactly one exists | `identity_invalid` | `identity_invalid`, no writes, no repair |
| Both exist, either malformed | `identity_invalid` | `identity_invalid`, no writes, no repair |
| Extra unexpected files in `identity/` | `identity_invalid` | `identity_invalid` |

Validation on load requires: `machine-id` exactly one canonical
lowercase UUIDv4 + LF (no BOM, extra whitespace or lines) and at
most 64 bytes; `identity.key` exactly one PEM `PRIVATE KEY`
PKCS#8 Ed25519 block (64-byte private key whose derived public
half matches) and at most 4 KiB; symlinked identity files are
rejected where the OS exposes link detection. Oversized files are
rejected before parsing so a planted huge file cannot exhaust
memory.

## Corrupt or partial config/identity: recovery is an administrator decision

Corrupt or partial identity — and corrupt config — is fail-closed
and **never auto-reset, regenerated, repaired or overwritten** by
any code path in this issue. The agent refuses with the pinned
code, leaves every file byte-for-byte unchanged, and any recovery
is an administrator decision (threat model §§5–6: persistent state
must not silently reset, because a half-created identity that
enrolment may already have seen must not mutate):

1. Stop and inspect. Copy the affected directory aside first if
   evidence matters; take care not to disclose `identity.key`
   while doing so.
2. For config: correct the file with a text editor (the agent
   never rewrites it), then re-run `sealrun config validate`.
3. For identity: either restore the whole `identity/` directory
   from a trusted backup, or — only as a deliberate administrator
   act outside the agent's commands — remove the identity
   directory while the machine is unenrolled and run
   `sealrun identity init` again. That creates a **new**
   `machine_id` and keypair; any server-side enrolment record for
   the old identity is orphaned and must be handled by the
   enrolment process, which is exactly why the agent itself offers
   no reset here.
4. Never hand-edit `machine-id` or `identity.key` into a
   combination the agent did not generate together: apart from
   format checks, `Load` requires the pair to validate together,
   and a hand-assembled pair is not a recovery path.

If the state directory is not writable by the service account,
`identity init` fails with a clear rejection rather than
escalating privileges or falling back to a world-writable
location. The local config/identity commands write no audit
entries; `sealrun enrol` failures are audited (see
[`docs/enrolment.md`](enrolment.md)). For the local commands the
CLI JSON on stdout is the operator-visible signal.

## What does not exist yet

After this issue (plus enrolment and transport): `sealrun enrol`
exists — it generates a CSR (never stored), handles the token in
memory only and stores the issued certificate/bundle under
`<state>/enrolment/` — and `sealrun serve` exists as a
heartbeat-only loop over that material. There is still no
catalogue sync, job polling/fetch or `status` command, no
certificate renewal/rotation (renewal is re-enrolment), and no
identity export/import or reset command. The agent remains
unprivileged and shell-free (`os/exec` appears nowhere in the
new packages), outbound-only. Nothing here is deployable
against a phase-2 server.
