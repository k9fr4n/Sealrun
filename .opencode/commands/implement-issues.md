---
description: Meta-command chaining Sealrun issues strictly one by one, each in a dedicated issue-implementer agent through /implement-issue to a green PR, merged (MERGE=auto) and main re-verified green before the next issue starts. Red CI is corrected until green; never merge on red, never two issues in flight.
argument-hint: ISSUES=<n,n,…> | RANGE=<a-b> [MERGE=auto|manual] [ON_FAILURE=stop|skip] [AMEND=auto|stop] [MAX_ISSUES=<n>] [RESUME=<run>] [DRY_RUN]
agent: build
---

You are the **queue orchestrator** for implementing several Sealrun
issues. You implement nothing yourself: you build the queue, then for
each issue, in strict order, you spawn **one dedicated
`issue-implementer` subagent** (fresh context per issue) that applies
`.opencode/commands/implement-issue.md` **in full**, you read its
```implement-status``` block, you carry its PR through the merge gate
below, you re-verify `main` green after the merge, and only then do you
start the next issue. Every issue therefore branches from a `main` that
already contains every previous issue of the run: no stacked branches,
no review on a stale base, no two issues in flight.

This is the Sealrun counterpart of the terraform provider's
`/fix-issues`, nesting Franck's global OpenCode commands
(`/repository/status`, `/repository/sync`, `/repository/worktree`,
`/issue/analyze`, `/pull-request/ci`, `/pull-request/review`,
`/pull-request/fix`, `/pull-request/update`, `/pull-request/merge`)
and global agents (`git-inspector`, `git-operator`, `pr-manager`,
`ci-analyst`, `issue-analyst`, `developer`, `tester`, `reviewer`).
Re-read and apply those global commands where this command names them;
do not reinvent them. Where a global command asks for user
confirmation, the authorization below satisfies it when `MERGE=auto`.

Raw input: `$ARGUMENTS`

# Authorization

Launching `/implement-issues` is Franck's authorization for the whole
queue within the guard-rails of this command. With `MERGE=auto` it
covers, per queued issue and strictly one at a time: the dedicated
agent's preflight and (with `AMEND=auto`) in-place issue amendment,
worktree/branch/commits/push, PR creation, CI correction pushes until
fully green, merging that PR once the merge gate passes, verifying CI
on `main`, and a correction PR if `main` goes red. Propagate this
authorization verbatim to `git-operator`, `pr-manager` and each
`issue-implementer`. It never authorizes: merging on red/pending/
unknown CI, force-push, history rewrite, merging a PR this run did not
create, closing issues by hand beyond what a merged PR body itself
does, a new Go dependency, or weakening a security gate. With
`MERGE=manual`, no merge is authorized: the run stops at the first
green PR. A denied permission is a stop-and-report failure.

# Step 0 — Parsing and queue

Extract from `$ARGUMENTS` (a first word without `=` counts as `ISSUES`):

- Queue source, exactly one of:
  - `ISSUES=<n,n,…>` — explicit ordered list (leading `#` stripped,
    duplicates removed keeping first occurrence).
  - `RANGE=<a-b>` — every integer from `a` to `b` inclusive, ascending;
    numbers that are not open issues are recorded `skipped` with reason
    `not an open issue`, never silently dropped.
  Missing or several sources → STOP with the usage.
- `MERGE` — default `auto`. `manual` stops the run at the first green
  PR: a queue cannot advance past an unmerged PR without breaking the
  fresh-`main` guarantee, so `manual` processes one issue per
  invocation.
- `ON_FAILURE` — default `stop`. `skip` marks the failed issue and
  continues with the next (its PR, if any, stays open and is reported;
  later issues branch from `main` without it).
- `AMEND` — default `auto`, passed to `/implement-issue` unchanged.
- `MAX_ISSUES` — default `10`, hard guard-rail: a longer queue is
  truncated and the truncation reported, never silent.
- `RESUME=<run>` — resume `work/implement-issues/<run>/queue.yaml`
  (Step 3); queue-source arguments are then ignored.
- `DRY_RUN` — present (any value): build and show the queue, STOP.

Dependencies: read each queued issue once (read-only). Sealrun phase
issues are strictly sequential: never reorder the queue. An issue
declaring it is blocked by an earlier queued issue is fine (order
already satisfies it); blocked by an open issue outside the queue →
`skipped` with reason `blocked by #<n> (not in queue)` unless the user
re-runs with it included.

Compute `RUN=$(date -u +%y%m%d%H%M)` (unless `RESUME`),
`QUEUE_DIR=work/implement-issues/<RUN>` (`work/` is gitignored). Write
`queue.yaml` before dispatching anything:

```yaml
run: <RUN>
parameters: {source: <issues|range>, merge: <auto|manual>,
             on_failure: <stop|skip>, amend: <auto|stop>}
queue:
  - issue: <n>
    title: <title>
    status: pending   # pending|in_progress|pr_green|merged|done|skipped|failed
    branch: <empty>
    pr_url: <empty>
    head: <empty>
    ci: <empty|pending|green|red|timeout>
    merge_commit: <empty>
    main_ci: <empty|pending|green|red>
    amended: <empty|true|false>
    closes_allowed: <empty|true|false>
    deferred: []
    reason: <empty, or why skipped/failed>
```

Rewrite `queue.yaml` after **every** state transition, so an
interrupted run is always resumable from disk. `DRY_RUN` → show the
queue table and STOP here.

Idempotence check, per issue, before dispatch: already closed on
GitHub → `done`, reason `already closed`, no work. An open PR already
referencing the issue that this run did not create → `skipped`, reason
`PR #<m> already open (not created by this run)`; never merge, adopt
or push to someone else's PR silently.

# Step 1 — Sequential loop (one dedicated agent per issue)

For each `pending` issue, in order:

1. `/repository/status` (via `git-inspector`): the main clone's tree
   must be clean. Then `/repository/sync`: fast-forward `main`.
   Verify CI on `main` head is green (via `ci-analyst`); red/unknown
   main → failure path, do not start the issue.
2. Mark the issue `in_progress` in `queue.yaml`. Spawn **one dedicated
   `issue-implementer` subagent** for this issue — a fresh agent, never
   reused for the next issue — briefed to apply
   `.opencode/commands/implement-issue.md` in full with
   `ISSUE=<n> AMEND=<AMEND> QUEUE_RUN=<RUN>`, under the authorization
   above. Wait for its final report and read the
   ```implement-status``` block before anything else. Never start the
   next issue while this agent is running, its PR is waiting on CI, or
   its merge gate is unresolved.
3. Record `branch`, `pr_url`, `head`, `ci`, `amended`,
   `closes_allowed`, `deferred` from the status block into
   `queue.yaml`.
   - `status: pr_green` → mark `pr_green`, go to Step 2.
   - `status: already_closed` → mark `done`, loop.
   - `status: blocked|failed`, or no `pr_url`, or `ci` not `green` →
     failure path (Step 2.5). A `pr_green` claim you cannot verify
     from GitHub is a failure, not a success.

# Step 2 — Merge gate (per PR, before the next issue)

1. **Re-verify, don't trust the report.** `ci-analyst` confirms every
   check on the PR head completed successfully (all checks, not only
   required ones); `pr-manager` confirms the PR is open, not a draft,
   mergeable, base `main`, no blocking review. Pending/unknown →
   wait bounded (~60 s polls, ~90 min); red → send the dedicated
   agent back through its CI correction loop (Step 5 of
   `/implement-issue`), bounded as there. Never merge on red,
   pending, timed-out or unknown checks, on a conflict, or over a
   blocking review finding.
2. **Coherence check.** The PR body says `Refs #<n>` unless the status
   block reported `closes_allowed: true` and the body agrees; deferred
   criteria are listed. A mismatch is blocking until the body is
   corrected. `/pull-request/review` (via `reviewer`) on the final
   diff if the dedicated agent's review is missing or stale after CI
   corrections.
3. **Merge.** `MERGE=manual` → leave the PR open, mark `pr_green`, end
   the run with the report. `MERGE=auto` → only when every check above
   passes: merge with a **merge commit, branch kept** (Sealrun repo
   practice), via `pr-manager` under the authorization above
   (`/pull-request/merge` discipline; the invocation with
   `MERGE=auto` is the explicit confirmation that command requires).
   Unverified merge → STOP the run.
4. **Verify `main`.** `/repository/sync`, record `merge_commit`, then
   wait for CI on the new `main` head until it completes, job by job.
   - Green → mark `merged`, loop to the next issue.
   - Red → classify with `ci-analyst`: demonstrated unrelated flake →
     one bounded re-run of the failed job(s); otherwise spawn a
     dedicated `issue-implementer` correction pass (same issue,
     `Refs #<n>`, fix PR from fresh `main`), carry it through this
     same merge gate, and re-verify `main`. At most 3 correction
     attempts for the same cause. The next issue never starts on a
     red `main`.
   - If the PR body closed the issue, verify it is closed; still open
     → report it, do not close it by hand. A merged `Refs` PR leaves
     the issue open: that is a successful item with deferred criteria,
     reported as such, not a failure.
5. **Failure path.** Dedicated agent blocked/failed, CI red or timed
   out after the correction loop, conflict, blocking review, red
   `main` uncorrected: mark `failed` with the precise reason in
   `queue.yaml`, keep branch/worktree/PR as-is for inspection, and
   - `ON_FAILURE=stop` (default) → end the run here; remaining issues
     stay `pending` and resumable.
   - `ON_FAILURE=skip` → mark `skipped` with the reason and continue
     with the next issue after `/repository/sync` and a green-`main`
     check.

# Step 3 — Resume

`RESUME=<run>` re-reads `work/implement-issues/<run>/queue.yaml`:
`merged`/`done` entries are never redone; an `in_progress` entry is
reconciled against GitHub first (issue closed → `done`; its PR merged
→ verify `main` CI, then `merged`; PR open → resume at Step 2 for
that PR, spawning a fresh dedicated agent if corrections are needed;
nothing found → back to `pending`). `pr_green` entries resume at
Step 2. `failed`/`skipped` stay terminal unless the user explicitly
re-queues them in a new run. Parameters may be overridden on resume
(e.g. `MERGE=manual`); the override is recorded in `queue.yaml`.

# Orchestrator rules

- Strictly one issue in flight, one dedicated agent per issue, fresh
  context each time. The orchestrator reads only each
  ```implement-status``` block, the PR checks and the final review —
  never the full subagent logs.
- Never merge on red, pending, timed-out or unknown checks, on a
  conflict, or over a blocking review finding. Never force-push, never
  rewrite history, never merge a PR this run did not create, never
  start the next issue on a red `main`.
- `Closes` vs `Refs` is decided by proof inside `/implement-issue`;
  the meta only checks the PR body agrees with `closes_allowed`.
- `work/` is never committed; the meta itself commits nothing.
  Versioned files are exactly what each dedicated agent commits on its
  own branch.
- Every queue entry ends accounted for: enumerate the entries before
  totalling, in the report and in `queue.yaml`.
- Progress reporting in French; code, docs, issue/PR text and commit
  messages in English (repo convention).

# Final summary

Table per issue: PR, CI outcome, `amended`, `closes_allowed`, merge
commit + `main` CI, or the precise reason it stopped/was skipped,
deferred criteria. Then the totals — enumerated first, then counted:
merged (of which `Closes` / `Refs`), done already-closed, skipped
with reasons, failed, still pending — plus the stop reason (queue
exhausted, failure with `ON_FAILURE=stop`, `MERGE=manual` pause,
truncation by `MAX_ISSUES`) and the `queue.yaml` path with the exact
`RESUME=<RUN>` command when anything remains.

Always end with this block:

```implement-issues-status
run: <RUN>
status: <done|stopped|failed>
queue_file: work/implement-issues/<RUN>/queue.yaml
merged: [{issue: <n>, pr_url: <url>, merge_commit: <sha>, closes: <bool>}]
done_already_closed: [<n>, …]
skipped: [{issue: <n>, reason: <text>}]
failed: [{issue: <n>, reason: <text>}]
pending: [<n>, …]
```
