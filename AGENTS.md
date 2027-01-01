# Sealrun — agent instructions

Go agent for Windows/Linux (`github.com/sealrun/sealrun-agent`, module
`github.com/sealrun/sealrun-agent`). The server is an untrusted courier: it can
only ask for a compiled-in command; the machine verifies and decides
locally. There is no shell and no inbound listener, by design.

## Read first

- `docs/THREAT_MODEL.md` + ADRs 0001–0005 (`docs/adr/`): the contract.
  Any change to a documented security property must update the threat
  model in the same PR. Do not weaken a gate to get green.
- `docs/command-contracts.md` before touching any command, catalogue
  format 2, or policy v2. `spec/protocol/README.md` §10 = closed
  reason-code registry; `spec/contracts/*.json` and
  `spec/protocol/{schemas,vectors,openapi.json}` are executable contracts.
- Where prose conflicts with code, trust executable sources
  (`agent/internal/cli/cli.go:registerCommands`, the `*_vectors_test.go`
  consumers, `.github/workflows/ci.yml`). Known stale prose: ROADMAP
  phase 4 says "no new command ships yet"; 7 commands are registered.

## Layout / entrypoints

- `agent/cmd/sealrun` → `agent/internal/cli.Run` (unprivileged agent).
  `agent/cmd/sealrun-helper` → `agent/internal/helper.Run` (separate
  privileged binary; re-verifies everything itself, has no network,
  catalogue or result code). `agent/cmd/sealrun-smokeprovision` is a
  test-only Windows packaging fixture, never shipped/installed — the
  only `os/exec` user in the tree.
- Commands live in `agent/internal/commands/<name>/`, wired explicitly
  in `cli.registerCommands`: no `init()` self-registration, reflection,
  plugins or blank imports. Current commands: `system.info`,
  `system.resources`, `storage.volumes`, `network.interfaces`,
  `service.list`, `service.status`, `service.restart`.
- `e2e/` is black-box: `TestMain` builds the real binary (plus an
  update-stamped one) into a temp dir; no skip, no prebuilt fallback.
  The reference server there is a test fixture, not a product — this
  repo ships no server.
- `spec/protocol/conformance_test.go` imports no agent package and pins
  the exact 20-file schema tree. Platform code is `_windows.go` /
  `_linux.go` plus `!linux && !windows` stubs (e.g. `host_unsupported.go`).

## Invariants tests will enforce (easy to break accidentally)

- No `os/exec`, shell or PowerShell anywhere under `agent/` (except
  `sealrun-smokeprovision`), no `net.Listen`-style inbound socket, and
  the agent graph must never import `agent/internal/helper`. Enforced
  by import/token scans (`commands/noexec_test.go`, `cli/purity_test.go`):
  do not even put forbidden tokens (service-control APIs, `net.Listen`)
  in agent non-test `.go` files, including comments. Read-only SCM/D-Bus
  tokens are allowed only inside `commands/serviceinventory`
  (`advapi32` also in `winservice`, for hosting its own service).
- Execution needs all gates, none substitutes for another: compiled
  registry caps → signed catalogue (may only tighten: subset platforms,
  ≤ timeout/output; format 1 grandfathered only for `system.info` +
  `service.restart`) → local policy → parameter schema → operator
  authorisation iff `sensitive`. Heartbeat `command.*` capabilities
  authorise nothing. Rollout order: upgrade agents first, then publish
  format-2 catalogues / policy v2 (old agents reject them).
- `service.restart` in the agent registry is inert/fail-closed; real
  dispatch happens only in managed `serve` via
  `servicerestart` → `helperclient`/`helperipc` → helper, which
  re-checks allowlist, replay store and audit independently. Never
  execute it (or any privileged op) in the agent process.
- Fail-closed everywhere, every refusal audited. Reason codes are a
  closed set: defined in `agent/internal/rejection`, registered in
  `spec/protocol/README.md` §10, never renamed. Adding one means
  updating both, plus `e2e/docs_test.go` (pinned registry count = 51
  and the declared-codes list, if operator docs name it).
- CLI I/O contract is pinned by CI smoke: exit 0 success/help/version
  (stdout only), 1 execution/internal, 2 usage (stderr only, nothing on
  stdout), 3 rejection. `run` prints exactly one JSON envelope line on
  stdout; `serve` keeps stdout empty (lifecycle → stderr). Help/version
  read no files, env or stdin.
- Separate trust roots (ADR 0002): catalogue, operator, update and
  enrolment-CA keys are distinct — never verify an artefact with the
  wrong root. Transport (mTLS) is never a source of trust.
- Windows: stdlib `syscall` lazy DLL bindings only — no cgo, WMI or
  PowerShell. A containerised agent sees its own mount/network
  namespace, not the host's; don't "fix" that in command code.

## Build & test (canonical source: `.github/workflows/ci.yml`)

Go version = `go.mod` (currently 1.27.5; CI uses `setup-go` with
`go-version-file`). Stdlib + `gopkg.in/yaml.v3` only; `CGO_ENABLED=0`
everywhere. No Makefile/task runner.

```bash
gofmt -l .                                   # CI fails on any output
go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./... -count=1
go list -m all                               # dependency surface check
# one package / one test:
CGO_ENABLED=0 go test ./agent/internal/<pkg>/ -count=1 -run '^TestName$'
CGO_ENABLED=0 go test ./e2e/ -count=1 -run '^TestPhase3[A-Za-z]+$'
# cross-compile (build only, proves no behaviour):
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build ./...
```

- Race step runs only a pinned package list on Linux CI — copy it from
  `ci.yml`, don't invent `go test -race ./...`.
- `govulncheck` / `staticcheck` are pinned in `ci.yml` env
  (`GOVULNCHECK_VERSION`, `STATICCHECK_VERSION`), installed with
  `go install <pkg>@<pin>` *outside* the module — never add them to
  `go.mod`, and never add exclusions to pass. Bump = manual, dedicated
  small PR. `staticcheck.conf` = `all` except `ST1000`.
- Fuzz: seed corpora under `agent/internal/**/testdata/fuzz/` replay as
  ordinary tests; CI runs bounded 10 s/target (`go test -run '^$'
  -fuzz '^FuzzName$' -fuzztime=10s ./agent/internal/<pkg>/`). A new
  decoder needs a fuzz target + committed seeds; a crash input is
  committed minimised, never deleted to go green.
- Version stamping: plain `go build` yields a dev build
  (`0.1.0-dev`, build `0`, commit `unknown`) for which updates are
  disabled. Release/CI stamp `-ldflags "-X .../buildinfo.Version=…
  -X .../buildinfo.BuildNumber=… -X .../buildinfo.Commit=…"`;
  BuildNumber = `MAJOR*1000000+MINOR*1000+PATCH`, each 0..999.

## Docs / packaging traps

- `e2e/docs_test.go:TestPhase3DocsConsistency`: every `Test*`/`Fuzz*`
  name cited in README's production-status table must exist; backticked
  snake_case tokens in `docs/{runbook,key-ceremony,incident-playbooks}.md`
  and that table must be registered reason codes (or in its classified
  non-code list); internal links must resolve; each playbook must name
  a detection code. Renaming a test or inventing a code breaks it.
- Format changes touch spec + vectors + code + `docs/command-contracts.md`
  together; vector files are read directly by `*_test.go` in `agent/`.
- `packaging/linux/check-sources.sh` pins exact lines (systemd units,
  polkit rule, sysusers/tmpfiles, examples, `installed-files.txt`).
  Change packaging, docs and pins together. In CI it runs with
  `REQUIRE_SHELLCHECK=1` after installing `dpkg rpm shellcheck`;
  Windows MSI smoke needs a Windows runner + pinned WiX (`ci.yml`).
- Honest-status rule (README): several phase-3 rows are CI-level
  approximations with named live-system residuals (booted systemd/SCM,
  live polkit, arm64 MSI). Don't round an approximation up to a proof.

## Workflow

- Phases 0–3 done; phase 4A in progress (`docs/ROADMAP.md`, issues
  #58–#76). Branch/commit style in history: `feat/phase4a-<topic>`,
  `feat: … (#NN)`, `fix(scope):`, `test:`, `docs:`, `style:`.
- Vulnerabilities: private GitHub advisory per `SECURITY.md` — never a
  public issue/PR describing the flaw.
- Formatting: tabs in Go, 2-space YAML/MD, LF everywhere
  (`.editorconfig`, `.gitattributes`).
