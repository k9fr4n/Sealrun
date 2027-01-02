# `updates.install` — exact-list patch installation (issue #72)

`sensitive` risk, `operational` data sensitivity, schema
version 1, platforms Linux and Windows, helper operation
`install_updates`, family `updates_install`. Admission
timeout 120 s (admission only, never the operation
duration), output cap 128 KiB, rate interval 3600 s with
burst 1, heartbeat capability `command.updates.install.v1`.
The long-operation contract it consumes is pinned in
[`docs/long-operations.md`](../long-operations.md); the
helper boundary in
[`docs/privileged-helper.md`](../privileged-helper.md);
the registry row in
[`docs/command-contracts.md`](../command-contracts.md).

The operator question is narrow: *install exactly these
updates, already seen pending on this machine, in this
machine's local maintenance window, and report what
happened to each one.* The server never says "bring this
machine up to date", and there is no parameter for a
repository, a download URL, a package file, a version to
force, or a script to run.

## Parameters (exact)

```json
{
  "update_ids": ["9f2c1a44-0000-4000-8000-000000000001:3"],
  "reboot_policy": "never",
  "max_duration_minutes": 240
}
```

Effective parameters always carry all three fields
(defaults materialised before canonicalisation, so
omitting a defaulted field and spelling the default are
the same authorisation digest):

- `update_ids` (required): array of 1..200 strings, each
  1..256 bytes matching
  `^[A-Za-z0-9][A-Za-z0-9._+:\-]{0,255}$`, unique
  bytewise. These are exactly the `updates.pending`
  identifier forms (Windows `guid:revision` lowercase,
  Linux package name). `update_ids` uses the additive
  catalogue `array` property type (string items with
  item-length and item-count bounds); catalogue
  `format_version` stays 2. Server order is conserved in
  the effective parameters, the authorised digest and the
  per-item result order.
- `reboot_policy` (optional, default `never`): exactly
  `never`, `if_required_in_window` or
  `schedule_separately`. Any other value (including case
  variants) is `parameters_invalid`. No value authorises
  an immediate unconditional reboot.
- `max_duration_minutes` (optional, default 240, range
  15..720): bounds execution from helper dispatch to
  terminal verification. It never extends a maintenance
  window or authorisation validity.

Unknown fields, duplicate keys, wrong types and
out-of-range values are `parameters_invalid`.

## Admission in one page

Local policy v3 must list the command exactly, run in
mode `operate`, cap data at least `operational`, allow
every category the pending items carry
(`updates.allowed_categories`, non-empty), bound the list
(`updates.max_updates_per_operation`, default 50) and —
for any reboot policy other than `never` — set
`updates.allow_reboot: true`. At admission, after the
channel, window and lock gates and **before** authorisation
reservation, the agent re-collects the pending set through
the same internal collector that backs `updates.pending`
and classifies each identifier:

- **installable**: present pending with an allowed
  category;
- **already present**: absent pending, but evidence
  proves the target state holds (Linux: installed at or
  beyond every candidate the cache states; Windows: the
  identity is present in the native installed history);
  absence alone never proves presence;
- **not applicable**: absent and not proven present;
- **category forbidden**: present with a forbidden
  category — the whole operation refuses with
  `policy_sensitive_not_authorised` before reservation,
  installs nothing and consumes no authorisation.

Admission outcomes are exact: an unreadable source (or,
on Linux, PackageKit absent from the system bus) refuses
`execution_failed` (audited internally as
`source_unavailable`); an all-not-applicable list refuses
`execution_failed`; a list with no installable item but
at least one already present is admitted with **no helper
dispatch** and terminates from its admission evidence;
otherwise the installable remainder is dispatched and
already-present / not-applicable items keep their
admission outcomes, making the terminal state `failed` if
any item is not applicable. An encoded registration frame
over the 16 KiB IPC cap refuses before reservation, and
an estimated terminal result over a tightened output
ceiling refuses `output_too_large`. An invented
identifier is indistinguishable from a withdrawn one;
both are `not_applicable` and are never installed.

The operator authorises against the last
`updates.pending` evidence; admission re-checks against
the machine's current local evidence. That is the
strongest statement this design can honestly make, and a
stale cache can therefore make an identifier absent at
admission or withdrawn before installation — both races
are reported per item, never hidden.

## Operation data

Admission returns the six-field operation envelope
(`schema_version`, `operation_id`, `family`, `state`,
`execute_at`, `cancellable` always false). Progress
phases are `queued`, `preparing`, `downloading`,
`installing`, `verifying`, `terminal`; `percent` is
derived from item counts only (null until the first item
resolves, capped at 99 while non-terminal, exactly 100
only at a `succeeded` terminal).

The terminal result carries exactly:

- `source`: `windows_update` or `packagekit` — the
  native mechanism that owns installation (the
  `apt`/`dnf` vocabulary describes inventory evidence;
  installation on Linux is PackageKit's);
- `reboot_policy`: the effective authorised value;
- `reboot_pending` / `reboot_performed`: booleans as
  pinned below;
- `items`: one `{update_id, category, outcome}` per
  authorised identifier in authorised order, `category`
  null for an item absent from the pending set, `outcome`
  one of `installed`, `already_present`, `not_applicable`,
  `failed`, `reboot_required`, `eula_required`,
  `interaction_required`, `outcome_unknown`.

Terminal state mapping is total: `succeeded` exactly
when every item is `installed`/`already_present`, or
`reboot_required` with `reboot_pending: true` under a
deferring policy; `failed` when any item is
`not_applicable`, `failed`, `eula_required` or
`interaction_required` (partial failure is failure with
per-item detail, never a rounded-up success, and no
rollback is attempted); `outcome_unknown` when any item
is `outcome_unknown` and no item already proves failure.
The record outcome detail is one of `all_installed`,
`partial_failure`, `reboot_pending`, `reboot_performed`,
`source_unavailable`, `deadline_exceeded`,
`outcome_unknown`.

## Windows and Linux native rules

**Windows** (helper): Windows Update Agent COM
(`Microsoft.Update.Session` searcher, downloader,
installer) for the exact registered identifiers only,
with fixed search criteria in code, the machine's
Microsoft Update / WSUS configuration left exactly as
found, and no terms ever accepted: an update whose
licence is not already accepted ends `eula_required`, is
excluded, and does not block others. Accepting terms is
an administrator act outside Sealrun, after which a new
operation may install the update. Windows Update calls
are synchronous and cannot be cancelled by a context
deadline: the operation bounds are checked between
phases, and an in-flight call runs to its own conclusion.

**Linux** (helper): PackageKit D-Bus only — typed
transactions over locally resolved package identifiers,
trusted packages only (transaction flags 0), no
package-manager process ever spawned, no configuration
read or modified. Category mapping: `security` when the
stated info is a security-update type, `critical` when
the stated severity is critical, `other` otherwise. A
name resolving to multiple candidates is ambiguous and
ends `failed` without installation. A package requiring
interactive configuration ends `interaction_required`
where the native error states that cause (the
failed-to-configure error with a failed exit) and
`failed` otherwise; Sealrun never answers a configuration
question. Authorisation to proceed through polkit comes
from the helper's installed identity and local polkit
configuration provisioned by the administrator in
packaging. Where PackageKit is absent, admission refuses;
coverage honesty per distribution family is documented in
the packaging notes — apt and dnf systems are served
through PackageKit where the distribution provides it,
and a dnf claim-none inventory source refuses admission
until a proven dnf collector exists.

## Deadlines and reboot

Installation starts only inside an open maintenance
window; the agent records the window end at admission
and the helper re-checks it. Once started, completion may
use the 120-minute grace after window end. No new item
or native transaction starts after the earliest of
(window end + 120 minutes), (dispatch +
`max_duration_minutes`), (admission + 12 h). An item in
flight at a bound is allowed to conclude inside the
bound; never-started items end `failed` with
`execution_timeout` or `maintenance_window_closed`
according to the binding bound.

Reboot policy:

- `never`: never reboots; `reboot_required` items report
  `reboot_pending: true` and the reboot is left to the
  administrator or a separate authorised `system.reboot`.
- `schedule_separately`: identical, with
  `reboot_pending: true` as the explicit signal for a
  separate `system.reboot` operation. This operation
  creates none and promises no scheduling.
- `if_required_in_window`: reboots only when every item
  is `installed`/`already_present`/`reboot_required`, at
  least one requires a reboot, both local permissions
  allow it, and the decision moment is before the
  registered window end. The intention is persisted and
  a `verifying` update emitted before the machine goes
  down; after reboot the operation re-verifies and
  terminates with `reboot_performed: true` on a changed
  boot identity. Any failed item, closed window or
  missing permission means no reboot, under the `never`
  outcome rules.

Chained reboot-and-continue orchestration is out of
scope: remaining stages are a new operator decision with
a fresh `updates.pending` list. There is no cancellation
for this family; the bounded duration and window rules
are the documented controls.

## Crash, restart and `outcome_unknown`

The agent operation record stores digests only. The
typed parameters and per-item state persist in the
helper record; the agent reconstructs the identical
re-presentation from the retained admitting job record
(the single documented exception in
[`docs/job-state.md`](../job-state.md): effective
parameters, authorisation envelope, window end, source
and per-item admission classification). On restart a
running operation is queried by re-presentation; a
helper terminal record is adopted only after agent-side
verification re-collection (native success with the item
still pending ends `failed`). With no helper record, the
agent re-collects and reconciles per item: proven
installed entries are `installed`, still-pending items
are `outcome_unknown` (never `failed`, never silently
reinstalled). Nothing is ever automatically
reinstalled, replayed or re-authorised; `outcome_unknown`
is a terminal, honest answer requiring a fresh list and
a new authorisation.

## Operator workflow

Build the list from a fresh `updates.pending` result,
authorise the exact ordered list for the exact machine,
and expect admission to re-check against current local
evidence. Read partial failure as failure with per-item
detail. Never expect rollback, chained
reboot-and-continue, licence acceptance, or installation
of anything not listed. Identifiers, titles, package
names, version strings, repository data and native error
text never appear in audit, heartbeat, status or IPC
responses.

Installed-system proof (real Microsoft Update/WSUS and
real PackageKit behaviour on each supported distribution)
is deferred to phase 4C.2 and is not claimed here.
