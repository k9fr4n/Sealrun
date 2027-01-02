# labtool — lab signing tooling (test-only, issue #75)

`labtool` generates fresh lab trust roots and the signed
artefacts the merged agent verifies: format-2 catalogue
(optionally with the nine-type `checks[]` section), policy
v3 files, operator authorisations, helper allowlists,
revocation lists, scenario job envelopes and DSSE update
manifests with artefact bundles. It is never shipped and
never invoked by the agent or helper at runtime. Private
keys are written only under a caller-chosen output
directory (mode 0600, keys dir 0700) and must never be
committed: `init` refuses an `--out` inside any git
worktree unless `--allow-in-repo` is passed deliberately.

Build (host): `go build -o labtool ./lab/labtool/cmd/labtool`.
Cross-compile for the Windows lab host (PowerShell):

```powershell
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
go build -o .\lab-out\labtool.exe ./lab/labtool/cmd/labtool
go build -o .\lab-out\labserver.exe ./lab/labserver
go build -o .\lab-out\evidence.exe ./lab/evidence/cmd/evidence
go build -o .\lab-out\fixturesvc.exe ./lab/fixturesvc
go build -o .\lab-out\fixtureproc.exe ./lab/fixtureproc
go build -o .\lab-out\failprog.exe ./lab/failprog
```

## Subcommands

- `init --out DIR [--catalogue-version N] [--force]
  [--allow-in-repo] [--with-checks --checks-volume-id ID
  --checks-service NAME]` — fresh roots under DIR:
  `keys/`, `trust/<catalogue-keyid>.pub`, `catalogue.json`,
  `policy-default.yaml`, `policy-optin.yaml`,
  `revocations.json`, `operator-trust.json`,
  `update-trust.json`, certs, `roots.json`. `--force`
  removes exactly the managed outputs first (no stale
  trust anchor survives). Every payload is built and
  validated in memory before anything is written, so a bad
  `--catalogue-version 0` leaves an existing DIR untouched.
  `--with-checks` needs a real collector `volume_id` (from
  `storage.volumes` on the target) and the fixture service
  name; see `catalogue` below.
- `catalogue --roots DIR --out FILE --version N
  [--with-checks --checks-volume-id ID --checks-service
  NAME] [--widen] [--issued-at RFC3339]` — re-emit a
  catalogue at a new version without regenerating roots.
  With checks the nine lab-safe declarations are emitted
  (disk_free_percent on the named volume at 1000bp,
  service_state on the fixture service expecting running,
  certificate_expiry store=system warn 365d,
  security_updates_pending_age 7d/security,
  reboot_pending_age 1h, memory/cpu thresholds 9900bp,
  antivirus_state require_realtime=false,
  server_contact_age max 60min). `--widen` is the hostile
  negative: first command one past its compiled timeout
  cap; the agent must refuse `catalogue_invalid`.
- `policy --kind default|optin [--services a,b]
  [--processes a,b] [--allowed-check-types t,…]
  [--window-days …] [--window-start HH:MM]
  [--window-end HH:MM] [--max-concurrent N]
  [--allow-force] [--allow-update-reboot] [--out FILE]` —
  opt-in lists are validated (pinned grammars, no
  duplicates, 64-entry caps) and invalid options are an
  error, never a silent fallback to defaults. Empty
  `--allowed-check-types` means all nine compiled types.
- `operator-auth --roots DIR --machine-id ID --job-id ID
  --command ID [--params JSON] [--catalogue-version N]
  [--validity-seconds N] [--issued-at RFC3339] [--out FILE]`
  — one bound authorisation (single-use, §900s cap,
  canonical effective-params digest).
- `job-envelope --roots DIR --machine-id ID --command ID
  [--job-id ID] [--params JSON] [--catalogue-version N]
  [--expires-in-seconds N] [--issued-at RFC3339]
  [--mint-operator-auth] [--operator-auth-file FILE]
  [--requested-timeout-seconds N] [--out FILE]` — a
  pre-signed raw job envelope for labserver static mode
  (`raw_envelope`); backdate `--issued-at` for an expired
  job. `--mint-operator-auth` binds a fresh authorisation
  with the operator root.
- `helper-allowlist --machine-id ID --out FILE
  [--operations op,…] [--services a,b] [--processes a,b]
  [--update-categories …] [--catalogue-version N]
  [--update-mode manual|auto] [--update-pinned-build N]
  [--update-health-window-seconds N] [--allow-force]
  [--allow-update-reboot]` — operations default to all
  eight only when the flag is unset (iteration-1
  compatibility). **Least privilege is explicit:** P-12
  service runs must pass a restricted list such as
  `--operations restart_service,start_service,stop_service`.
  Processes obey the pinned grammar
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and the 64-entry cap.
  `update_mode`/`update_pinned_build` (0..999999999)/
  `update_health_window_seconds` (180..3600) mirror the
  merged helper allowlist contract.
- `revocations --roots DIR --out FILE --version N` —
  `--version` is **required**. Lists carry
  `next_update = issued + 24h`: the agent's semantic
  validation caps the window at 24h (a wider window is
  refused `trust_store_invalid` — verified live), and the
  agent refuses stale lists past `next_update`, so a live
  lab regenerates at least daily at an incremented
  version, never a silent reissue at one version. Lists
  are empty by design in the lab tooling.
- `update-artefacts --agent PATH --helper PATH --out-dir
  DIR [--os linux|windows]` — copy a binary pair into the
  bundle dir under the staged names the agent expects
  (`sealrun`/`sealrun-helper`, or `.exe` on Windows),
  refusing symlinked sources, and print the SHA-256/size
  summary the manifest will pin.
- `update-manifest --roots DIR --artefacts-dir DIR
  --out FILE --version X.Y.Z [--build N]
  [--old-version X.Y.Z] [--os …] [--arch amd64|arm64]
  [--min-catalogue-version N] [--sign-with update|job]
  [--issued-at …] [--expires-at …]` — DSSE-sign the
  update manifest (payload type
  `application/vnd.sealrun.update.v1+json`) over the hashed
  bundle. `--build` must encode `--version`
  (`MAJOR*1000000+MINOR*1000+PATCH`); `--old-version` is
  validated strictly below the new build (anti-downgrade
  sanity; not emitted — the manifest has no old-version
  field). `--sign-with job` is the hostile wrong-root
  negative. Serve the manifest file with labserver
  `-update-manifest` and the bundle dir with `-update-dir`
  (artefact URLs are the staged file names).

## Health-failure update pair (P-21)

Construction (verified against agent/internal/updateverify
step 9 and the helper install path — the helper checks
manifest-pinned size + SHA-256 of the pair only; there is
no further binary-identity check):

```bash
# 1. Build the exit-1 agent artefact and stage the pair
#    (real helper of the new build as the helper half).
CGO_ENABLED=0 go build -o /tmp/failprog ./lab/failprog
labtool update-artefacts --agent /tmp/failprog \
  --helper /tmp/sealrun-helper-new --out-dir /tmp/bundle-hf --os linux

# 2. Sign the manifest with the update root.
labtool update-manifest --roots $ROOTS --artefacts-dir /tmp/bundle-hf \
  --out /tmp/manifest-hf.json --version 0.2.0 --old-version 0.1.0

# 3. Serve both (labserver -update-manifest /tmp/manifest-hf.json
#    -update-dir /tmp/bundle-hf), approve the held build per
#    docs/update.md, and let the update apply: the new agent
#    exits 1 immediately, writes no health marker, the helper
#    health watch expires, and the retained previous pair is
#    restored with the failed build recorded.
```

Health-window pace (P-21): for the health-failure run, set
the health window to **180s in BOTH places** — the agent
config `update:` block (`health_window_seconds: 180`, beside
`mode`) and the helper allowlist
`update_health_window_seconds` (via
`labtool helper-allowlist --update-health-window-seconds 180`).
The 600s default is valid but slow: failure detection waits
out the full window before rollback, in both components.

Windows: build `failprog` with `GOOS=windows` (staged as
`sealrun.exe`) and use `--os windows`.
