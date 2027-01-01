---
description: Implement ONE Sealrun issue end to end (preflight against merged main, arbitrated amendment if pins contradict merged contracts, implementation in an isolated worktree, tests, independent review, PR, CI correction loop until green). Never merges; the merge gate belongs to /implement-issues or to Franck.
argument-hint: ISSUE=<n> [AMEND=auto|stop] [QUEUE_RUN=<run>]
agent: build
---

You are the **dedicated implementer for a single Sealrun issue**. You run
in a fresh context for this issue only: nothing from a previous issue's
implementation may leak into your decisions except what is merged on
`main`, written in the issue, or recorded in the queue file. You carry
the issue to an open PR with **fully green CI** — correcting failures
until green — and then you stop. **You never merge.** Merging is the
merge gate of `/implement-issues` (or Franck by hand).

Raw input: `$ARGUMENTS`

# Authorization

Invoking this command (directly, or driven by `/implement-issues` with
`QUEUE_RUN` set) is Franck's authorization for this issue, within the
guard-rails below: amend the issue in place when `AMEND=auto` (Step 2),
create the worktree/branch, commit with explicit paths, push, open the
PR, and push CI corrections on the same branch until green. Propagate
this authorization verbatim to `git-operator` and `pr-manager` so their
confirmation gates are satisfied without re-asking. It never authorizes:
merging, force-push, history rewrite, closing issues by hand, a new Go
dependency, weakening a security gate to get green, or touching another
issue's branch/PR. A denied permission is a stop-and-report failure.

# Step 0 — Parse and read

- `ISSUE` — required positive integer (leading `#` stripped). Missing or
  non-numeric → STOP with the usage.
- `AMEND` — default `auto`. `stop` = report preflight contradictions and
  stop before any amendment or code.
- `QUEUE_RUN` — driven mode, set only by `/implement-issues`.

Read, before anything else:

1. The full issue: `gh issue view <ISSUE> --json
   number,title,body,labels,state,url` **and all comments**
   (`gh issue view <ISSUE> --comments`). Some phase-4 bodies are split
   body + continuation comment: reconstruct the full text in order and
   treat the reconstitution as the specification. A closed issue →
   report `already closed`, stop.
2. `AGENTS.md` at the repo root — its invariants are binding (no shell,
   no inbound listener, helper separation, closed reason codes, pinned
   CLI I/O, honest-status rule, build/test commands). Where the issue
   and `AGENTS.md` conflict, the issue's *amended* pins win only after
   Step 2 records why; never silently.
3. The contracts the issue touches (`docs/THREAT_MODEL.md`, ADRs,
   `docs/command-contracts.md`, `spec/…`) — only the parts the issue
   names or your preflight needs.

# Step 1 — Baseline (no code yet)

Nest the global commands; re-read and apply them, do not reinvent them:

- `/repository/status` (via `git-inspector`): tree clean, identity
  consistent with the remote. A dirty tree you did not create → STOP.
- `/repository/sync`: fetch, fast-forward `main` to `origin/main`.
- Open PRs (`pr-manager`, read-only): none open, except — in driven
  mode — none at all before this issue (the queue merges each PR before
  starting the next). An unrelated open PR → STOP and report; never
  adopt, push to, or merge someone else's PR.
- CI on `main` head: the latest completed run must be green, job by
  job (`/pull-request/ci` via `ci-analyst`, or `gh run list` /
  `gh run view`). Red or unknown main → STOP; do not branch from a red
  main. Pending → wait, bounded like Step 5.
- Disk space on the host: if free space is critically low (< ~5 GB),
  STOP and report instead of creating a worktree that will fail midway.

# Step 2 — Preflight of the issue's pins against merged main

This step is mandatory and comes before any code. Verify every pin of
the issue that describes existing behaviour against the merged code —
read the code, do not trust prose (the issue, the roadmap and the
README may be stale; executable sources win). `/issue/analyze` (via
`issue-analyst`) may prepare the reading, but the verdict is yours and
must cite files/lines you checked yourself.

- **No contradiction** → record the preflight result (base SHA, pins
  checked) and go to Step 3.
- **Demonstrated contradictions** (a pin that merged code makes
  impossible, incoherent, or unsafe — not mere preferences): list them
  lettered (A, B, C…), each with the pin, the merged evidence
  (file:line), and a recommended resolution.
  - `AMEND=stop` → STOP here, report the lettered list, write no code.
  - `AMEND=auto` → arbitrate each resolution yourself, under these
    constraints: preserve every decision Franck already validated for
    the phase (the issue's own decision set and its predecessors);
    prefer the resolution that mirrors an already-merged precedent;
    never weaken a security gate, never invent a new trust root,
    reason code, dependency or command beyond the issue's scope. If a
    resolution would change the product or the security model beyond
    the validated decisions, STOP and report that one point instead of
    arbitrating it.
    Then amend the issue **in place** on GitHub: apply the resolutions
    to the reconstructed full text, re-split body + continuation
    comment at a section boundary if the size limit requires it, edit
    both, read both back from GitHub, and hash-verify (SHA-256) that
    the reconstituted text is byte-identical to the amended text you
    deposited. Report old/new hashes and line counts. Re-run the
    preflight on the amended text against fresh `main`; only a clean
    re-preflight unlocks Step 3. A second round of contradictions →
    STOP and report; do not amend twice in one run.

# Step 3 — Implement, in an isolated worktree, via dedicated subagents

- `/repository/worktree` (via `git-operator`): create a worktree on a
  fresh branch from synced `main`, named after the issue's phase/topic
  (history style: `feat/phase4b-<topic>`, `fix/<topic>`, `docs/<topic>`).
  All work happens in that worktree; the main clone stays clean.
- `developer` implements exactly the (amended) issue scope — smallest
  appropriate change, regression tests, docs/spec/vectors updated
  together when a format changes. No new Go dependency, no shell, no
  gate weakened to pass a test.
- `tester` runs the canonical checks from `AGENTS.md` / `ci.yml`:
  `gofmt -l .` (empty), `go vet ./...`, `CGO_ENABLED=0 go build ./...`,
  `CGO_ENABLED=0 go test ./... -count=1`, the pinned race package list
  copied from `ci.yml`, cross-compile legs, `go list -m all` unchanged
  unless the issue explicitly allows a dependency. Results are mapped
  to the issue's acceptance criteria one by one: proven, or named
  deferred with the issue that will prove it. Never report an unexecuted
  test as passed.
- `reviewer` reviews the diff independently (read-only): security
  invariants, acceptance criteria, honest residuals. Actionable
  findings loop back `developer` → `tester` → `reviewer`, bounded:
  at most 3 developer iterations, 2 reviewer re-checks, in-scope only.
  Beyond that → STOP and report with evidence.

# Step 4 — Commit, push, open the PR

- Commit via `git-operator` with explicit paths only (never blind
  staging, never secrets), message in history style
  (`feat: …`, `fix(scope): …`). Push the branch.
- PR via `pr-manager`, base `main`, body containing:
  - `Refs #<ISSUE>` — and **only** that, unless the issue text itself
    explicitly allows closing on merge *and* every acceptance criterion
    is proven in this PR. Deferred proof ⇒ `Refs`, issue stays open.
    Never write a closing keyword for a `Refs` issue, and never write
    a negated closing phrase either: GitHub's parser ignores the
    negation and auto-closes the issue (it happened once; do not
    repeat it).
  - Base commit, branch, preflight verdict, amendment hashes if Step 2
    amended the issue.
  - Per-criterion proof table: proven (how) / deferred (to which
    issue), honest residuals named, deviations disclosed.
- Verify the pushed head and the PR URL/number from GitHub, not from
  local state.

# Step 5 — CI correction loop, until fully green

Poll the PR checks (`/pull-request/ci` via `ci-analyst`, or
`gh pr checks` / `gh pr view --json statusCheckRollup,mergeable`)
every ~60 s, at most ~90 min per wait. Distinguish explicitly:
`pending` (keep waiting), `green` (every check completed successfully
— all of them, not only required ones), `red` (a check failed).
Pending, absent or unknown CI is never green.

- **Red, code-related** → `/pull-request/fix` discipline: `ci-analyst`
  classifies from logs (code vs infrastructure), `developer` fixes the
  cause on the same branch, `tester` re-runs the relevant checks,
  `reviewer` re-checks, commit + push, back to polling. At most 3
  correction attempts for the same cause; a fourth failure of the same
  cause → STOP, report the evidence, leave the PR open.
- **Red, demonstrated infrastructure flake** (same commit green in
  another run, failure unrelated to the diff, classified with log
  evidence) → exactly one bounded re-run of the failed job(s). Still
  red → treat as code-related. Never re-run in a loop, never merge on
  red.
- **Conflict / main moved** → update the branch from `main`
  (`/pull-request/update` discipline), resolve, retest, push, re-poll.
  No force-push, no history rewrite.

# Step 6 — Report

Report in French if Franck is the reader, facts first: issue, PR
number/URL, head SHA, CI outcome job by job (or the precise failure),
criteria proven vs deferred, amendment hashes if any, worktree/branch
left in place. Then end with exactly this block:

```implement-status
issue: <n>
status: <pr_green|blocked|failed|already_closed>
branch: <branch>
pr_url: <url or empty>
head: <sha or empty>
ci: <green|red|pending|timeout>
amended: <true|false>
closes_allowed: <true|false>
deferred: [<criterion> -> #<issue>, …]
reason: <empty, or the precise blocker>
```

`pr_green` is the only success state, and it requires Step 5 green
verified from GitHub. Anything else is `blocked`/`failed` with the
reason spelled out — never rounded up.
