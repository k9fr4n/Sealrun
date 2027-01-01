# OpenCode commands for Sealrun

Project commands that chain issue implementation end to end, nesting
Franck's global OpenCode commands (`/repository/*`, `/issue/*`,
`/pull-request/*`, `/delivery/*`) and global agents (`developer`,
`tester`, `reviewer`, `git-inspector`, `git-operator`, `pr-manager`,
`ci-analyst`, `issue-analyst`).

## `/implement-issues` — the chain

Treats issues strictly one by one. Each issue runs in a **dedicated
`issue-implementer` agent** (fresh context per issue) that carries it
to a PR with fully green CI — correcting failures until green — then
the orchestrator merges the green PR, re-verifies CI on `main`
(correcting `main` if it goes red), and only then starts the next
issue. Never merge on red, never two issues in flight.

```text
/implement-issues RANGE=70-76
/implement-issues ISSUES=70,71,72 MERGE=auto ON_FAILURE=stop
/implement-issues RANGE=70-76 MERGE=manual        # stop at first green PR
/implement-issues RANGE=70-76 AMEND=stop          # report preflight contradictions, amend nothing
/implement-issues RANGE=70-76 DRY_RUN             # show the queue only
/implement-issues RESUME=<run>                    # resume an interrupted run
```

Defaults: `MERGE=auto`, `ON_FAILURE=stop`, `AMEND=auto`,
`MAX_ISSUES=10`. Launching the command is the authorization for the
queue within its guard-rails; `MERGE=manual` is the escape hatch.
Queue state lives in `work/implement-issues/<run>/queue.yaml`
(gitignored) and is rewritten at every transition, so any interrupted
run resumes from disk.

## `/implement-issue` — one issue, dedicated agent

The per-issue half, usable alone:

```text
/implement-issue ISSUE=70
```

Preflight of the issue's pins against merged `main` before any code;
demonstrated contradictions are arbitrated and the issue amended in
place (hash-verified read-back) when `AMEND=auto`, otherwise reported
and stopped. Implementation in an isolated worktree via
`developer` → `tester` → `reviewer`, PR in `Refs #<n>` unless closing
is explicitly allowed and every criterion is proven, then the CI
correction loop until fully green. It never merges: the merge gate
belongs to `/implement-issues` or to Franck.

## Agent

`.opencode/agents/issue-implementer.md` is the dedicated per-issue
subagent. `.opencode/opencode.jsonc` raises `subagent_depth` to 3 so
orchestrator → issue-implementer → developer/tester/reviewer nesting
works.
