# Command contracts

The contracts every phase 4A command consumes. The binary implements
`system.info`, `service.restart`, and the inventory commands
`system.resources`, `storage.volumes`, `network.interfaces`,
`service.list`, `service.status`, `process.list`,
`software.inventory`, `updates.pending`, `security.posture`,
`certificates.inventory`, `session.list` and
`logs.query`, plus the phase-4B service-control and reboot
commands `service.start`, `service.stop`, `system.reboot` and
`system.reboot_cancel` (issue #70, documented at the end of
this page), and the identity-bound `process.terminate`
(issue #71, documented at the end of this page);
`system.reboot_cancel` is the single compiled
`operate` command. The
[security posture](security-posture.md) command documents
its per-platform evidence in its own page, as do the
[certificates and sessions](certificates-sessions.md)
commands and the [log query](logs-query.md) command.

## Three independent gates

A command runs only if all three agree, plus an operator
authorisation when it is sensitive:

1. the **compiled registry** says it exists and sets its hard limits;
2. the **signed catalogue** declares it, and may only restrict it;
3. the **local policy** allows it.

None substitutes for another. A heartbeat capability is none of them
and authorises nothing.

## Registry

| `id` | schema | risk | data sensitivity | helper | timeout cap | output cap | rate interval |
|---|---:|---|---|---|---:|---:|---:|
| `system.info` | 1 | `read-only` | `public-machine` | none | 30 s | 16 KiB | 10 s |
| `service.restart` | 1 | `sensitive` | `operational` | `restart_service` | 120 s | 16 KiB | 60 s |
| `system.resources` | 1 | `read-only` | `operational` | none | 10 s | 16 KiB | 10 s |
| `storage.volumes` | 1 | `read-only` | `operational` | none | 10 s | 64 KiB | 30 s |
| `network.interfaces` | 1 | `read-only` | `operational` | none | 10 s | 64 KiB | 30 s |
| `service.list` | 1 | `read-only` | `operational` | none | 15 s | 128 KiB | 30 s |
| `service.status` | 1 | `read-only` | `operational` | none | 10 s | 16 KiB | 10 s |
| `process.list` | 1 | `read-only` | `sensitive-data` | none | 15 s | 128 KiB | 30 s |
| `software.inventory` | 1 | `read-only` | `sensitive-data` | none | 60 s | 256 KiB | 300 s |
| `updates.pending` | 1 | `read-only` | `operational` | none | 60 s | 256 KiB | 300 s |
| `security.posture` | 1 | `read-only` | `sensitive-data` | none | 30 s | 64 KiB | 300 s |
| `certificates.inventory` | 1 | `read-only` | `sensitive-data` | none | 30 s | 128 KiB | 300 s |
| `session.list` | 1 | `read-only` | `sensitive-data` | none | 10 s | 32 KiB | 30 s |
| `logs.query` | 1 | `read-only` | `sensitive-data` | none | 30 s | 128 KiB | 30 s |
| `service.start` | 1 | `sensitive` | `operational` | `start_service` | 120 s | 16 KiB | 60 s |
| `service.stop` | 1 | `sensitive` | `operational` | `stop_service` | 120 s | 16 KiB | 60 s |
| `system.reboot` | 1 | `sensitive` | `operational` | `schedule_reboot` | 30 s | 16 KiB | 60 s |
| `system.reboot_cancel` | 1 | `operate` | `operational` | `cancel_reboot` | 30 s | 16 KiB | 10 s |
| `process.terminate` | 1 | `sensitive` | `sensitive-data` | `terminate_process` | 60 s | 16 KiB | 30 s |
| `updates.install` | 1 | `sensitive` | `operational` | `install_updates` | 120 s | 128 KiB | 3600 s |

All twenty run on Linux and Windows. Dispatch of `service.restart` stays
additionally bounded by the helper IPC deadline. The registry is
compiled in and immutable.

Risk is `read-only`, `operate` or `sensitive`. Data sensitivity is a
separate axis: `public-machine` < `operational` < `sensitive-data`.

Phase 4B adds two registry metadata fields. `operation_family`
is null or one of `service_control`, `system_reboot`,
`process_terminate`, `updates_install`; non-null implies
`sensitive` risk and a helper operation, and marks a long
operation admitted through the contract in
[docs/long-operations.md](long-operations.md). `rate_burst` is
the token-bucket capacity: **1 for every sensitive command**
(including the existing `service.restart` — a deliberate 4B.1
tightening of the phase-4A burst-5 rule, which cost only
bounded collection work) and 5 for `read-only`/`operate`
commands; no catalogue, policy or job can raise it. The single
named exception to "`operate` implies no helper" is
`system.reboot_cancel`: `operate` risk, helper
`cancel_reboot`, family null, because it only reduces risk on
an already-authorised scheduled reboot.

Command-ID segments are `[a-z][a-z0-9_]*` (phase 4B amendment
I): the pinned ID `system.reboot_cancel` is valid, no
previously valid ID changes, and previously invalid underscore
IDs become syntactically valid inert unknowns.

All five rows of the original 4B.1 table are compiled in the
production registry above since issues #70/#71/#72:
`service.start`, `service.stop`, `system.reboot`,
`system.reboot_cancel`, `process.terminate` and
`updates.install` (admission timeout 120 s — admission only,
never the operation duration — output cap 128 KiB, rate
interval 3600 s, burst 1). No future 4B business entry
remains. The catalogue carries no operation, window,
concurrency or execution field; one declaring such a field is
`catalogue_invalid`.

`updates.install` parameters are the exact effective set
`{update_ids, reboot_policy, max_duration_minutes}`:
`update_ids` is an `array` property (the additive schema
language extension of issue #72, catalogue
`format_version` still 2) of 1..200 unique strings of
1..256 bytes each matching
`^[A-Za-z0-9][A-Za-z0-9._+:\-]{0,255}$`; `reboot_policy` is
one of `never` (default), `if_required_in_window`,
`schedule_separately`; `max_duration_minutes` is an integer
15..720 (default 240). Defaults are materialised before
hashing. Its terminal operation-update result is the strict
five-field object (see
[docs/commands/updates-install.md](commands/updates-install.md)).

## Catalogue `format_version` 2

Each command has exactly `id`, `schema_version`, `risk`,
`data_sensitivity`, `platforms`, `max_timeout_seconds`,
`max_output_bytes` and `parameters`. The envelope, signature and
anti-rollback rules are unchanged.

- A known command must match the registry: same `schema_version`,
  `risk`, `data_sensitivity` and parameter schema, a subset of the
  platforms, and timeout and output no higher than the caps. Anything
  else rejects the whole catalogue as `catalogue_invalid`.
- An unknown, well-formed command is inert: a job naming it is
  `command_not_implemented`.
- Format 1 stays accepted. It takes registry defaults for
  `system.info` and `service.restart`; declaring any later known
  command in format 1 is `catalogue_invalid`.
- The declaration is checked again at job time against the running
  binary.
- Format 2 may carry one additional top-level field, `checks`
  (issue #68): 0 to 64 declarative local-check entries, each
  exactly `id`, `type`, `enabled`, `severity`,
  `interval_seconds`, `failure_threshold`, `recovery_threshold`
  and `params` before defaults (the last five are optional and
  default as pinned in [docs/local-checks-events.md](local-checks-events.md)).
  Validation is strict and whole-catalogue: an unknown field at
  any level, an unknown type, a duplicate `id`, an out-of-bounds
  interval/threshold/parameter, a missing `service_name`, a
  malformed certificate fingerprint, or a clear level on the
  wrong side of its threshold rejects the entire catalogue as
  `catalogue_invalid` and the previously accepted catalogue
  remains in force. Format 1 catalogues and format 2 catalogues
  without `checks` declare no checks.

## Policy `version` 2

Version 1 files keep their grammar and get the defaults below; a
version 1 file with a version 2 field is `policy_invalid`.

```yaml
version: 2
mode: read-only
allowed_commands:
  - system.info
limits:
  max_read_only_jobs_per_hour: 120   # 1..120, tighten only
data:
  max_sensitivity: operational
  allow_process_owner: false
  allow_process_command_line: false
  allow_session_identity: false
  allow_log_messages: false
  allow_mount_paths: false
  allow_install_paths: false
logs:
  allowed_sources: [system]          # system security application auth journal
checks:
  allowed_types: []
```

`checks.allowed_types` accepts `disk_free_percent`, `service_state`,
`certificate_expiry`, `security_updates_pending_age`,
`reboot_pending_age`, `memory_used_percent`, `cpu_used_percent`,
`antivirus_state` and `server_contact_age`. The empty default is
deliberate: no check runs on a default policy, however the catalogue
is written. Enabling a type is a local administrator act (see
[docs/local-checks-events.md](local-checks-events.md)); checks are
not commands — they never consult `allowed_commands`, never consume
the read-only rate budget, and are gated by type and by
`data.max_sensitivity` instead. Requesting a field
whose opt-in is off is refused (`policy_data_not_allowed`), never
silently redacted.

## Job pipeline

After the unchanged steps 0 to 10:

| Step | Check | Code |
|---|---|---|
| 11a | policy loads, command allowlisted | `policy_missing`, `policy_invalid`, `policy_command_not_allowed` |
| 11b | `operate` and `sensitive` need mode `operate` | `policy_operate_not_authorised`, `policy_sensitive_not_authorised` |
| 11c | data sensitivity within the local maximum | `policy_data_not_allowed` |
| 12 | parameters valid; defaults applied before hashing | `parameters_invalid` |
| 12b | field opt-ins, gated-field data ceilings and exact allowlists | `policy_data_not_allowed`, `policy_sensitive_not_authorised` |
| 13 to 20 | operator authorisation: required for `sensitive`, refused otherwise | existing codes |
| 20b | rate limit (contract `rate_burst`: 1 sensitive, 5 otherwise), before the authorisation is reserved | `command_rate_limited` |
| 20c | long-operation redelivery: binding-only verification returns the stored admission outcome before replay check, rate limit and reservation (temporal validity and revocation freshness not re-applied); differing binding is a replay | `job_replay` |
| 20d | long-operation channel: server opt-in and queue/state reserve rule | `operation_channel_unavailable`, `job_state_invalid` (corrupt state) |
| 20e | long-operation window and ceilings: reboot `execute_at` inside a window and within `reboot.max_delay_seconds`; updates start inside a window | `maintenance_window_closed`, `policy_sensitive_not_authorised` |
| 20f | long-operation concurrency slot and family lock | `operation_conflict` |
| 20g | `process.terminate` identity pre-check (after the gate, before reservation) | `process_identity_mismatch`, `policy_sensitive_not_authorised` |
| 21 | reserve (atomic replay bundle) and dispatch | existing codes |
| 22–24 | long operations: create the operation, persist intent, register with the helper, persist the admission result envelope | `job_state_invalid`, helper codes |

`event_invalid` (server rejection of a signed event batch) and
`event_queue_full` (local event-queue bound) are produced by the
local checks engine only; no job can mint them.

## Heartbeat capabilities

Sorted, unique, at most 128 strings of at most 96 characters. The
existing capabilities are kept, plus `platform.linux` or
`platform.windows`, `arch.amd64` or `arch.arm64`, and
`command.<id>.v<schema_version>` for each compiled command supported
on the running platform — including `command.system.resources.v1`,
`command.storage.volumes.v1`, `command.network.interfaces.v1`,
`command.service.list.v1`, `command.service.status.v1`,
`command.process.list.v1`, `command.software.inventory.v1`,
`command.updates.pending.v1`,
`command.security.posture.v1`,
`command.certificates.inventory.v1`,
`command.session.list.v1` and
`command.logs.query.v1` on
both platforms. The software capability claims no RPM
coverage and the updates capability claims no dnf
coverage; coverage is reported per result through the
partial rules. Catalogue and
policy do not change the list.
Servers must ignore unknown capabilities. No hostname, address, OS
string or policy content is sent. The server can tell which commands a
build supports; this is accepted.

Issue #68 amended pin A adds one server opt-in to the heartbeat
exchange: the optional boolean response field `events_v1`. Only
after a response signals `events_v1: true` does the agent announce
`checks.v1` and `events.v1` and attempt `POST /v1/events`; before
opt-in (and against a server that never opts in) the request is
byte-identical to the pre-issue shape and nothing is sent. The
field is a signal, never an authorisation: catalogue and policy
gates for checks apply unchanged.

## Result data and pagination

These are reusable helpers (`agent/internal/datacontract`).
`system.resources`, `storage.volumes`, `network.interfaces` and the
service inventory commands (next section) consume them;
`system.info` and `service.restart` results are unchanged.

The data object carries `schema_version`, `collected_at` (UTC,
seconds), `partial` and `unavailable` (`{field, reason}`, at most 256,
sorted). `partial` is true exactly when `unavailable` is not empty.
Reasons: `permission_denied`, `not_supported`, `source_unavailable`,
`not_found`, `timeout`, `truncated`, `invalid_source_data`.

List commands take `limit` (default 100, 1..500) and `cursor`, and
answer with `page`: `limit`, `returned`, `next_cursor`, `truncated`.
The cursor is bound to the command, schema version and filters; any
deviation is `parameters_invalid`. It is **not signed**: tampering can
only skip or repeat items the caller may already read. There is no
snapshot isolation, so items may appear, disappear or move between
pages.

## Ceilings and rate limiting

The timeout is the smallest of the catalogue maximum, the policy
maximum and the job's requested timeout (or the policy default). The
output cap is the smallest of the registry, catalogue and policy caps,
and 512 KiB for managed jobs. The catalogue can never exceed the
registry. Excess output is `output_too_large`; JSON is never
truncated.

Managed jobs are limited per command (burst 5, one token per rate
interval) and, for read-only commands, per sliding hour. The state is
in memory: **a restart resets it**. The local CLI is not rate limited.

## Inventory commands: `system.resources` and `storage.volumes`

Both are `read-only` / `operational`, run on Linux and Windows, and
use no helper. A compromised server can learn only bounded capacity
numbers for allowlisted machines at a bounded rate (registry rate
intervals 10 s and 30 s, burst 5, plus the global read-only hourly
cap). Plainly: **no file names, no directory traversal, no mounting,
no device paths, labels, serials or UUIDs, and no shell**. Network
and removable volumes are excluded by default, and mount paths are
disclosed only when the request parameter and the local policy
opt-in both allow them. A `data.max_sensitivity: public-machine`
ceiling refuses both commands (`policy_data_not_allowed`), and an
operator authorisation attached to either job is refused
(`operator_authorisation_mismatch`).

### `system.resources`

Parameters (effective parameters include the defaults):

| Parameter | Type | Default | Range |
|---|---|---|---|
| `sample_window_ms` | integer | 250 | 0..1000 |

Any other parameter, a mistyped value or an out-of-range value is
`parameters_invalid`. The window is a sampling delay between two
counter reads, never a since-boot average: with `sample_window_ms: 0`
CPU utilisation is `null` with
`{field: "cpu_utilization_basis_points", reason: "source_unavailable"}`
and `partial: true`. If the window plus collection cannot fit in the
remaining job deadline, utilisation degrades to `null`/`timeout` and
the rest of the result is still returned; only expiry of the job
deadline itself is `execution_timeout`.

Result `data` (envelope fields plus exactly these):

| Field | Type / unit | Semantics |
|---|---|---|
| `logical_cpu_count` | integer ≥ 1, always present | Logical processors visible to the agent. In a container this is the host-visible count, not a cgroup CPU quota; no quota field is invented. |
| `cpu_utilization_basis_points` | integer 0..10000 (2375 = 23.75%) or `null` | Busy share of the counter deltas over the sample window, rounded to nearest. A delta implying more than 100% is `invalid_source_data`, never silently clamped. Treat it as a windowed sample, not an instantaneous gauge. |
| `load_1m_milli`, `load_5m_milli`, `load_15m_milli` | integer ≥ 0 (load average × 1000) or `null` | Linux only, each bounded to 1,000,000 milli. On Windows all three are `null` with reason `not_supported` on every result (`partial: true`); load is never synthesised from CPU utilisation. |
| `memory_total_bytes`, `memory_used_bytes`, `memory_available_bytes` | integer ≥ 0 or `null` | `used + available = total` by construction (`used` is derived as total − available), so reclaimable page cache counts as available, not used. If total or available cannot be read, the affected fields are `null` with `unavailable` entries and no inconsistent triple is emitted. |
| `swap_total_bytes`, `swap_used_bytes` | integer ≥ 0 or `null` | No swap configured is the known-none `0`/`0` with no `unavailable` entry. `swap_used_bytes ≤ swap_total_bytes`, or both are unavailable. Historical swap-out is reported as-is, never "corrected". |

Example (Linux):

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T09:00:00Z",
  "partial": false,
  "unavailable": [],
  "logical_cpu_count": 8,
  "cpu_utilization_basis_points": 2380,
  "load_1m_milli": 1250,
  "load_5m_milli": 900,
  "load_15m_milli": 750,
  "memory_total_bytes": 17179869184,
  "memory_used_bytes": 8589934592,
  "memory_available_bytes": 8589934592,
  "swap_total_bytes": 4294967296,
  "swap_used_bytes": 1048576
}
```

Whole-command failure (`execution_failed`, `data: null`) happens only
when no field group can be collected at all (including a logical CPU
count below 1) or an internal invariant breaks; one bad source
degrades only its own fields. The serialised `data` fits 16 KiB by
construction.

### `storage.volumes`

Parameters (all optional booleans, defaults `false`; no path, device,
filter or pagination parameter exists):

| Parameter | Effect |
|---|---|
| `include_mount_paths` | Also requires local policy `data.allow_mount_paths: true`. Without the opt-in the job is refused `policy_data_not_allowed` at pipeline step 12b and nothing is collected — never silently redacted. With `false`, `mount_point` is `null` for every volume and has no `unavailable` entry. |
| `include_network_volumes` | Include network volumes. Excluded kinds are simply absent (known-filtered, no `unavailable` entry) and are filtered out before any capacity call, so a stale NFS mount cannot hang the default path. |
| `include_removable_volumes` | Include removable volumes, with the same before-the-call filtering. |

Including a network volume never mounts, wakes or probes it beyond
the capacity call the OS already supports for a mounted volume. A
stale mount that cannot answer yields null capacities
(`timeout`/`source_unavailable`), bounded by the job deadline as far
as the OS allows and by a 2 s per-call bound after which the pending
call is not started again; a blocking OS call cannot always be
interrupted, and documentation states so rather than promising
otherwise.

Result `data` is the envelope plus `volumes`: at most 256 items,
sorted by `volume_id` byte-wise. More than 256 after filtering
returns the first 256 deterministically with `partial: true` and
`{field: "volumes", reason: "truncated"}`. An empty array means no
volume matched the filters (known-none). Enumeration failure of the
primary source is `execution_failed` with `data: null`; per-volume
failures degrade to `partial`. Example:

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T09:00:00Z",
  "partial": false,
  "unavailable": [],
  "volumes": [
    {
      "volume_id": "0123456789abcdef0123456789abcdef",
      "mount_point": null,
      "filesystem": "ext4",
      "total_bytes": 1099511627776,
      "used_bytes": 549755813888,
      "free_bytes": 494780232499,
      "read_only": false,
      "kind": "local"
    }
  ]
}
```

Item fields:

| Field | Type | Semantics |
|---|---|---|
| `volume_id` | exactly 32 lowercase hex chars | First 16 bytes of SHA-256 over a domain-separated platform identity. An opaque correlation ID, **not anonymisation and not a serial number**: stable only best-effort (device numbers and mount points can change across reboots), so servers must not treat it as permanent identity. |
| `mount_point` | string ≤ 1024 chars or `null` | Non-null only when parameter and policy opt-in both allow. Linux: the mount point (`/`, `/var/lib/...`). Windows: the drive root (`C:\`). Control characters or non-UTF8 in a mount point make it `null` with `invalid_source_data`. |
| `filesystem` | string ≤ 64 chars or `null` | Lowercase as reported by the OS (`ext4`, `xfs`, `tmpfs`, `ntfs`, `refs`, `fat32`, ...), never a device name. Unavailable as `volumes.<volume_id>.filesystem`. |
| `total_bytes`, `used_bytes`, `free_bytes` | integer ≥ 0 or `null` | `free_bytes` is space available to an unprivileged caller (Linux `f_bavail`, Windows free bytes available to the caller), so `used + free` may be less than `total` (reserved blocks, quotas): alerting must use `free/total`, not `total − used`. `used ≤ total` always, else the capacities are unavailable `invalid_source_data`. |
| `read_only` | boolean or `null` | `null` with an `unavailable` entry when the OS does not say. |
| `kind` | `local` / `network` / `removable` / `unknown` | Unknown-kind volumes are included even when network and removable are excluded; only known network/removable volumes are filtered. |

If the serialised `data` somehow exceeded the effective cap the
outcome would be `output_too_large` (pipeline backstop), never
truncation; the item and field caps bound it to 64 KiB by
construction.

### `network.interfaces`

A bounded, passive, read-only view of the machine's own interfaces:
name, kind, state, optional MAC address, IP addresses with prefix
lengths, default gateways, configured DNS servers, MTU and byte
counters. Plainly: **no scan, no capture, no ARP/neighbour table, no
route table, no connections, no active DNS, no probing, and no shell**.
Default gateways are read from local configuration only; DNS servers
are listed, never queried. A compromised server can learn only the
machine's own bounded interface configuration at a bounded rate
(30 s refill, burst 5, plus the global read-only hourly cap), and
MAC addresses only when the machine owner raised the local data
ceiling. Names are operational data and can reveal VPN/tunnel
presence. Interface configuration maps network topology, so the
command is `operational` sensitivity: a
`data.max_sensitivity: public-machine` ceiling refuses it with
`policy_data_not_allowed`, the command must be allowlisted exactly,
and an operator authorisation on the job is
`operator_authorisation_mismatch`. Audit entries carry the command,
code and effective-parameter hash only — never names, addresses or
MACs.

Parameters (both optional booleans; no name filter, family filter,
target host or pagination parameter exists):

| Parameter | Default | Effect |
|---|---|---|
| `include_mac_address` | `false` | Request MAC addresses. Requires local policy `data.max_sensitivity: sensitive-data`; without it the job is refused `policy_data_not_allowed` at pipeline step 12b and nothing is collected — never silently redacted. With `false`, `mac_address` is `null` for every interface with no `unavailable` entry, whatever the ceiling. |
| `include_ip_addresses` | `true` | With `false`, `addresses`, `gateway_addresses` and `dns_servers` are empty arrays for every interface (known-withheld, no `unavailable` entry, `partial` unaffected). Gateways and DNS follow the same switch; there is no way to request them while withholding interface addresses. |

Unknown or mistyped parameters are `parameters_invalid`. Effective
parameters include the defaults for audit hashing.

Result `data` is the envelope plus `interfaces`: at most 128 items,
sorted by `interface_id` byte-wise. More than 128 returns the first
128 deterministically with `partial: true` and
`{field: "interfaces", reason: "truncated"}`; an empty array means
no interfaces were found (known-none, not fabricated). If the
serialised `data` exceeded the effective 64 KiB cap the outcome
would be `output_too_large` — the item and field caps bound the
typical result, and the pipeline backstop (never silent JSON
truncation) covers the abstract worst case. Whole-command failure
(`execution_failed`, `data: null`) happens only when the primary
enumeration fails entirely (Linux `net.Interfaces` error, Windows
`GetAdaptersAddresses` failure after the bounded sizing loop);
per-interface and per-field failures degrade to `partial`. Example:

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T09:00:00Z",
  "partial": false,
  "unavailable": [],
  "interfaces": [
    {
      "interface_id": "0123456789abcdef0123456789abcdef",
      "name": "eth0",
      "kind": "ethernet",
      "state": "up",
      "mac_address": null,
      "addresses": [
        {"family": "ipv4", "address": "192.0.2.10", "prefix_length": 24},
        {"family": "ipv6", "address": "2001:db8::10", "prefix_length": 64}
      ],
      "gateway_addresses": ["192.0.2.1"],
      "dns_servers": ["192.0.2.53"],
      "mtu": 1500,
      "rx_bytes": 123456789,
      "tx_bytes": 987654321
    }
  ]
}
```

Item fields:

| Field | Semantics |
|---|---|
| `interface_id` | Exactly 32 lowercase hex chars: first 16 bytes of SHA-256 over `"sealrun-interface-v1\0" + platform + "\0" +` the stable source identity (Linux: interface name + ifindex; Windows: adapter GUID). An opaque correlation ID — **not anonymisation**, and no GUID, ifindex or MAC is emitted as the ID. Best-effort stable only: ifindexes and names can change across reboots or hardware changes. |
| `name` | OS interface name as reported (`eth0`, `wlan0`, `Ethernet`, `Wi-Fi`), 1..128 chars, no control characters and valid UTF-8. An interface whose name cannot be represented is omitted entirely with one aggregate `{field: "interfaces", reason: "invalid_source_data"}` entry. On Linux a name that fails the sysfs path grammar is never used as a path component (kind/state fall back to flags, counters are unavailable). |
| `kind` | `ethernet` / `wifi` / `loopback` / `virtual` / `unknown`, from OS evidence only, never from the name. Precedence: loopback, then wifi, then virtual, then ethernet. VLAN, bond and bridge members are not modelled as relationships in schema 1: every interface is a flat item, and a VLAN sub-interface reports `virtual` on Linux. |
| `state` | `up` / `down` / `unknown`. Linux `operstate`: `up` → `up`; `down`, `lowerlayerdown`, `notpresent` → `down`; `dormant`, `testing`, `unknown` or unreadable → `unknown`, with interface flags as fallback only when sysfs is absent. Windows `OperStatus`: up → `up`; down/not-present/lower-layer-down → `down`; dormant/testing/unknown → `unknown`. An administratively up interface with no link reports `down`/`unknown`, never optimistic `up`. State is a snapshot at `collected_at`; flapping interfaces may differ between calls. |
| `mac_address` | Lowercase colon-separated hex (6 bytes, or 8 groups for an 8-byte EUI-64) or `null`. `null` with no entry when withheld by parameter. When requested and allowed but the interface has no MAC (loopback, some tunnels) or an all-zero MAC: `null` with `{field: "interfaces.<interface_id>.mac_address", reason: "not_supported"}`. Malformed OS hardware addresses are `invalid_source_data`. |
| `addresses` | At most 32 `{family, address, prefix_length}` entries (`ipv4`/`ipv6`), canonical `netip` text (dotted quad; RFC 5952 IPv6; zone identifiers stripped — the item is the scope; IPv4-mapped IPv6 stays IPv6 only when the OS reported it as IPv6), sorted by family (ipv4 first), then address bytes, then prefix length, duplicates removed. The same address with two prefix lengths is two entries. Link-local and loopback addresses are included. More than 32: first 32 after sorting with `truncated`. An address whose prefix the OS does not provide (including a non-contiguous Linux mask, or the Windows 255 sentinel) is omitted with `source_unavailable` — never guessed as /24 or /64. A /32 or /128 host address and point-to-point prefixes are legal and emitted as reported. |
| `gateway_addresses` | At most 16 canonical IP strings, deduplicated, sorted by family then bytes: **default-route gateways for this interface only**. Empty means no default gateway via this interface (known-none). More than 16: `truncated` on the field path. No metric/preference is emitted, so list order carries no preference meaning. An on-link default (`0.0.0.0`/`::` next hop) contributes no gateway. The route table is never enumerated into the result, and no non-default route influences any field. |
| `dns_servers` | At most 16 canonical IP strings, deduplicated, sorted: configured resolvers only, never queried; resolver preference order is not preserved. Windows: per-adapter list. Linux: the system resolver list from `/etc/resolv.conf`, repeated on each non-loopback interface because Linux resolver configuration is system-wide; loopback gets `[]`. A stub resolver (for example `127.0.0.53`) is reported as configured, not resolved through. Search domains are never emitted. A missing Linux resolver file is `[]` with one aggregate `source_unavailable` entry (only when IP data was requested); malformed nameserver values are skipped with an aggregate `invalid_source_data` entry, never emitted raw. Servers must not infer per-interface resolver policy on Linux. |
| `mtu` | Configured interface MTU (never probed; no packet is sent), integer 68..1000000 — jumbo frames above 9000 included — or `null`: `not_supported` when the OS reports none, `invalid_source_data` for out-of-range values. |
| `rx_bytes`, `tx_bytes` | Cumulative octet counters as the OS reports them (Linux sysfs statistics, Windows `InOctets`/`OutOctets`), integers ≥ 0 or `null` with an `unavailable` entry. They include headers as the driver counts them, are not comparable across drivers at byte precision, and may wrap or reset on interface recreation/reboot: a server computing rates must treat a decrease as a reset. No packet/error/drop counts exist in schema 1. |

Withheld versus unknown stays distinguishable: parameter-withheld IP
data and MACs are `null`/`[]` with no entry; requested-but-unreadable
gateway/DNS sources are `[]` **with** an aggregate entry and
`partial: true`; known-none (no default gateway, no configured DNS)
is `[]` with no entry.

Platform sources are pinned in the matrix below. Limitations, plainly:
the agent sees only its own network namespace (a containerised agent
reports the container's interfaces, not necessarily the host's);
Linux DNS is system-wide and repeated per non-loopback interface;
`interface_id` stability is best-effort; counters wrap and reset.

### `service.list` and `service.status`

A bounded, read-only view of operating-system services on Linux
(systemd `.service` units only) and Windows (`SERVICE_WIN32`
services only). Plainly: **no service is started, stopped, enabled,
disabled, masked or otherwise changed; no command line, executable
path, argument, execution account, environment variable, working
directory, dependency list, failure action, trigger, free-text
description or display name is ever read, returned, logged or
audited, in any mode, under any policy opt-in**. There is no opt-in
for them, and no other unit type (sockets, timers, mounts, paths,
slices, scopes, devices, targets, or Windows drivers) is inventoried
in schema 1. Both commands run in the unprivileged agent, never
contact the helper, and share one backend (at most one inventory
execution at a time). Service names reveal installed software and
patch posture, so both commands are `operational`: a
`data.max_sensitivity: public-machine` ceiling refuses both with
`policy_data_not_allowed`, the command must be named exactly in
`allowed_commands`, and an operator authorisation on either job is
`operator_authorisation_mismatch`. Audit entries carry the command,
code, parameter names and the effective-parameter hash only — never
a service name, native state or result data. Rate limits are 30 s
(`service.list`) and 10 s (`service.status`) refill, burst 5, plus
the global read-only hourly cap.

Legacy behaviour: a format 1 catalogue cannot declare either
command (`catalogue_invalid` — only `system.info` and
`service.restart` are grandfathered), and a version 1 policy behaves
exactly as the policy section above describes (defaults applied,
exact `allowed_commands` membership still required).

#### `service.list` parameters

| Parameter | Default | Range / vocabulary |
|---|---|---|
| `state` | `"all"` | one of `all`, `running`, `stopped`, `failed`, `unknown`; anything else (including `starting`/`stopping`, which appear only under `all`) is `parameters_invalid` |
| `limit` | `100` | integer 1..500; floats, strings, zero, negatives and values above 500 are `parameters_invalid` |
| `cursor` | `""` (absent) | opaque string of at most 512 characters minted by a previous `service.list` page with the same effective `state`; a cursor from another command or filter, malformed or tampered, is `parameters_invalid`. `null` is not accepted in schema 1 (write `""` or omit the parameter) |

No other parameter exists: no name pattern, prefix or substring
search, sort selector or detail flag. Filtering by `state` happens
before pagination, and sorting is by `name` ascending, byte-wise on
the exact returned bare name (total, because names are unique after
the exclusion rule below). The cursor is a position in the live
table, not a snapshot: services installed or removed between pages
may be skipped or repeated, which is documented behaviour, not an
error.

#### `service.list` result

The envelope plus `items` and `page`. Each item has exactly four
fields: `name` (bare service name — Linux unit name without the
`.service` suffix, Windows service key name, never the display
name), `state` (`running`, `stopped`, `starting`, `stopping`,
`failed` or `unknown`), `start_mode` (`automatic`, `manual`,
`disabled`, `masked` or `unknown`; `masked` is Linux-only and
Windows never emits it) and `native_state` (the pinned platform
token below, at most 64 characters). A source entry whose bare name
cannot match the service-name grammar is excluded with one
aggregated `{field: "items", reason: "invalid_source_data"}` entry;
names are never normalised, lower-cased, trimmed or truncated to
fit. At most 10000 service entries are collected: beyond that the
result is `partial: true` with `{field: "items", reason:
"truncated"}` and pages over the deterministically sorted collected
subset. An empty `items` with `partial: false` means no matching
service is known to exist; no source at all is `execution_failed`,
never an empty list. Example:

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T18:00:00Z",
  "partial": false,
  "unavailable": [],
  "items": [
    {
      "name": "sshd",
      "state": "running",
      "start_mode": "automatic",
      "native_state": "active/running"
    }
  ],
  "page": { "limit": 100, "returned": 1, "next_cursor": null, "truncated": false }
}
```

#### `service.status` parameters and result

Exactly one required parameter, `service_name`, matching the shared
bare-name grammar `^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$` (the same
single definition as `service.restart`, which additionally rejects
a `.service` suffix): `sshd.service`, display names with spaces,
`a/b`, `a\b`, `-sshd`, empty, 129 characters and non-ASCII are all
`parameters_invalid` — in managed mode at pipeline step 12 (before
any authorisation check, and with no `sensitive_services` lookup)
and again at standalone execution. Template instances such as
`worker@3` name that instance exactly. No other parameter exists.

The result is the envelope plus `service`: exactly seven fields —
`name` (the exact requested name, echoed only after the service is
found), `state`, `start_mode` and `native_state` as in list items,
plus `main_pid`, `exit_code` and `state_since`. The three extras
follow pinned per-state null rules: `main_pid` is systemd `MainPID`
or Windows `dwProcessId` (0 becomes `null`; a running service with
no reported main process is `null` with
`{field: "service.main_pid", reason: "source_unavailable"}`, a
transitional or stopped/failed service is a plain `null`).
`exit_code` is Linux `ExecMainStatus` or Windows `dwWin32ExitCode`,
reported only for stopped/failed services (while
running/starting/stopping it is a plain `null`); the Windows
service-specific code is **never** substituted — a stopped service
with `ERROR_SERVICE_SPECIFIC_ERROR` (1064) is `stopped` with
`exit_code: null` and `{field: "service.exit_code", reason:
"source_unavailable"}`. `state_since` is the Linux systemd
state-entry timestamp (`ActiveEnterTimestamp` for active/failed,
`InactiveEnterTimestamp` for inactive, microseconds since the
epoch; zero or absent is `null` with `source_unavailable`), and on
Windows is always `null` with `{field: "service.state_since",
reason: "not_supported"}` and `partial: true`, because SCM query
APIs expose no trustworthy state-entry time. A service that does
not exist succeeds with `service: null`, `partial: true` and
`{field: "service", reason: "not_found"}`; permission denied on the
single-service query likewise succeeds with reason
`permission_denied`. Only a wholesale source failure (system bus or
SCM unreachable) is `execution_failed`, and a deadline expiry is
`execution_timeout`; neither returns partial JSON. Example:

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T18:00:00Z",
  "partial": false,
  "unavailable": [],
  "service": {
    "name": "sshd",
    "state": "running",
    "start_mode": "automatic",
    "native_state": "active/running",
    "main_pid": 1234,
    "exit_code": null,
    "state_since": "2026-12-30T08:15:00Z"
  }
}
```

#### State and start-mode mapping (exhaustive; unmapped is `unknown`)

Linux `native_state` is `<ActiveState>/<SubState>` after each token
is validated against `^[a-z][a-z0-9-]{0,31}$` (an invalid token
becomes `unknown` with an aggregated `invalid_source_data` entry on
`items.native_state` / `service.native_state`; a joined token over
64 characters is truncated on a character boundary with
`truncated`). Any other value maps as follows:

| Linux `ActiveState` (+ `SubState`) | Normalised state |
|---|---|
| `active` with substate `running`, `exited` or `reloading` | `running` |
| `reloading` | `running` |
| `activating` | `starting` |
| `deactivating` | `stopping` |
| `inactive` | `stopped` |
| `failed` | `failed` |
| anything else (including `maintenance`, `active` with any other substate) | `unknown` |

| Linux `UnitFileState` | `start_mode` |
|---|---|
| `enabled`, `enabled-runtime`, `static` | `automatic` (the `static` step is lossy: "started by dependency" has no closer value) |
| `disabled` | `manual` |
| `masked`, `masked-runtime` | `masked` |
| `linked`, `linked-runtime`, `alias`, `indirect`, `generated`, `transient`, `bad`, empty, anything else | `unknown` |

A unit file with no loaded unit has no determinable loaded state
from the list calls, so it is `unknown` with `native_state`
`unknown`. A loaded unit with no unit file (transient or generated)
keeps its mapped state with `start_mode: unknown`.

Windows `native_state` is the exact `dwCurrentState` constant name
(`SERVICE_RUNNING`, etc.; unrecognised codes are `unknown`):

| Windows `dwCurrentState` | Normalised state |
|---|---|
| `SERVICE_RUNNING` | `running` |
| `SERVICE_STOPPED` | `stopped`, or `failed` when `dwWin32ExitCode` is non-zero and not 1064 (see the B4 rule above) |
| `SERVICE_START_PENDING`, `SERVICE_CONTINUE_PENDING` | `starting` |
| `SERVICE_STOP_PENDING`, `SERVICE_PAUSE_PENDING` | `stopping` |
| `SERVICE_PAUSED` | `unknown` (the normalised vocabulary has no paused value; the native token is preserved) |
| anything else | `unknown` |

| Windows `dwStartType` | `start_mode` |
|---|---|
| `SERVICE_AUTO_START` (delayed or not), `SERVICE_BOOT_START`, `SERVICE_SYSTEM_START` | `automatic` |
| `SERVICE_DEMAND_START` | `manual` |
| `SERVICE_DISABLED` | `disabled` |
| anything else | `unknown` |

Never returned, in any mode: service command lines, executable
paths or arguments, execution accounts, environment variables,
working directories, dependency lists, failure actions, triggers,
free-text descriptions, display names, unit-object paths, and (in
list items) process identifiers, exit codes or timestamps. The
serialised `data` must fit the effective cap (128 KiB for list,
16 KiB for status, tightened by catalogue and policy); a page that
does not fit is `output_too_large` with no items — JSON is never
silently truncated and items are never dropped to make a page fit.

### `process.list`

A bounded, read-only view of the running process table on
Linux and Windows, paginated over the whole table in a
pinned order. Plainly: **no process is ever signalled,
suspended or otherwise acted on; no executable path,
working directory, environment variable, open file or
handle, network connection, loaded module or library,
memory map, thread list, window title, session identifier,
or numeric UID/SID is ever read, returned, logged or
audited, in any mode, under any policy opt-in**. There is
no opt-in for those fields. Executable names alone disclose
installed software and running workloads, owners disclose
who is doing what, and command lines routinely contain
tokens, passwords, file paths and business data, so the
command is `sensitive-data`: a default local policy (data
ceiling `operational`) refuses it outright with
`policy_data_not_allowed`, a version 1 policy refuses it
the same way (its defaults put the ceiling at
`operational`), and a format 1 catalogue cannot declare it
(`catalogue_invalid` — only `system.info` and
`service.restart` are grandfathered). The command must be
named exactly in `allowed_commands`, runs in the
unprivileged agent, never contacts the helper, and needs no
operator authorisation; one attached to the job is
refused (`operator_authorisation_mismatch`). Audit entries
carry the command, code, parameter names and the
effective-parameter hash only — never a process name, owner
or command line. Rate limit is 30 s refill, burst 5, plus
the global read-only hourly cap, and at most one execution
runs at a time.

The opt-ins, in plain language: the base inventory needs
the exact command allowance plus
`data.max_sensitivity: sensitive-data`. Owner names
additionally need `data.allow_process_owner: true`, and
command lines additionally need
`data.allow_process_command_line: true`. Asking for a field
whose opt-in is off refuses the whole job
(`policy_data_not_allowed` at pipeline step 12b) before any
of that data is read — it is never silently dropped. With
an include flag off, the field is `null` for every item
with no `unavailable` entry and the backend does not read
that data at all. **Command lines are returned verbatim
with no redaction**: enabling
`allow_process_command_line` means trusting every holder
of the job-signing key with whatever operators put on
command lines. Leave both opt-ins off unless a machine
class genuinely needs them; owner data reveals user
activity patterns on workstations.

#### `process.list` parameters

| Parameter | Default | Range / vocabulary |
|---|---|---|
| `limit` | `100` | integer 1..500; floats, strings, zero, negatives and values above 500 are `parameters_invalid` |
| `cursor` | `""` (absent) | opaque string of at most 512 characters minted by a previous `process.list` page with the same effective `sort`, `include_owner` and `include_command_line`; a cursor from another command, sort or include flags, malformed or tampered, is `parameters_invalid`. `null` is not accepted in schema 1 (write `""` or omit the parameter) — the merged `service.list` precedent, because the schema subset rejects nulls |
| `sort` | `"pid"` | one of `pid`, `memory_desc`, `cpu_desc`; anything else is `parameters_invalid` |
| `include_owner` | `false` | boolean; non-boolean values are `parameters_invalid`, with no coercion |
| `include_command_line` | `false` | boolean; same strictness |

No other parameter exists: no PID filter, name pattern,
owner filter, minimum-memory threshold or session
selector. The server receives pages of the whole table and
filters itself; the agent offers no query language over
process data. Sorting is total and deterministic: `pid`
ascending; `memory_desc` descending `resident_bytes` with
nulls last, ties by ascending pid; `cpu_desc` descending
`cpu_time_ms` with nulls last, ties by ascending pid. The
cursor encodes the last returned sort key plus pid, bound
to the command, schema version, sort and include flags. It
is a position in a live table, not a snapshot: processes
starting or exiting between pages, and counters moving
under the descending sorts, can duplicate or omit entries
across pages; `sort: pid` is the stable choice for a walk.
Page size may change between pages.

#### `process.list` result

The envelope plus `items` and `page`. Each item has
exactly eleven fields:

| Field | Type | Semantics |
|---|---|---|
| `pid` | integer > 0 | PID 0 (Linux swapper, Windows System Idle Process) is excluded from the inventory entirely. |
| `parent_pid` | integer > 0 or `null` | `null` when the recorded parent is PID 0 or the platform reports none. A parent that has exited but whose PID is still recorded is reported as recorded; liveness is not verified. No ancestry walk exists in schema 1. |
| `name` | string 1..256 chars | Executable base name only, never a path. Linux: the `comm` value from `/proc/<pid>/stat` (the kernel truncates it to 15 visible characters; a longer name is never reconstructed from the command line). Windows: `szExeFile` from the snapshot. Control characters are replaced with `?`; a name empty after sanitisation becomes `unknown` with `{field: "items.name", reason: "invalid_source_data"}`; over 256 characters it is truncated on a character boundary with `{field: "items.name", reason: "truncated"}`. |
| `state` | `running` / `sleeping` / `stopped` / `zombie` / `unknown` | Linux from the `stat` state character, exhaustive: `R` → `running`; `S`, `I` → `sleeping`; `T`, `t` → `stopped`; `Z` → `zombie`; `D`, `X`, `x`, `K`, `W`, `P` and anything else → `unknown` (uninterruptible sleep and exiting have no honest equivalent here). Windows exposes no per-process state through the snapshot, so every enumerated process is `running`; suspended processes are not distinguished in v1. |
| `started_at` | RFC 3339 UTC or `null` | Linux: `/proc/stat` `btime` plus the `starttime` tick offset. Windows: creation time from `GetProcessTimes`. Tick-rate degradation below. |
| `resident_bytes` | integer ≥ 0 or `null` | Linux: `VmRSS` from `/proc/<pid>/status`, converted from kibibytes. Windows: working-set size. A Linux kernel thread has no `VmRSS` line: `null` with no entry, because "no resident user memory" is known. |
| `virtual_bytes` | integer ≥ 0 or `null` | Linux: `VmSize` from status. Windows: virtual size from the native process virtual-memory counters query (`NtQueryInformationProcess` VM counters). Same null rules as `resident_bytes`. |
| `cpu_time_ms` | integer ≥ 0 or `null` | Cumulative user plus system CPU time since process start, as a counter (never a percentage; rates need two authorised snapshots). Linux: `utime` + `stime` ticks. Windows: kernel plus user `GetProcessTimes`, converted from 100-nanosecond units truncated toward zero. |
| `owner` | string ≤ 256 chars or `null` | `null` with no entry when not requested (the backend reads no owner data then). When requested and opted in: Linux resolves the effective UID from status against a bounded parse of `/etc/passwd`; Windows opens the process token and resolves the account with `LookupAccountSid`, formatted `DOMAIN\user` or bare `user`. An unresolvable UID/SID is `null` with aggregated `source_unavailable`; the numeric UID and SID string are never emitted as fallback. |
| `command_line` | string ≤ 1024 chars or `null` | `null` with no entry when not requested (nothing is read then). When requested and opted in: Linux reads `/proc/<pid>/cmdline` under an 8192-byte cap and joins NUL-separated arguments with single spaces; an empty command line (kernel thread) is the known empty string. Windows uses the native command-line query class under the same byte cap; where that class is unsupported the field is `null` with aggregated `not_supported` — process memory is never walked instead. Control characters other than space are replaced with `?`; the value is otherwise verbatim, with no redaction. |
| `command_line_truncated` | boolean | True exactly when a returned `command_line` was cut to fit 1024 characters or the 8192-byte source cap; false when the line is complete, empty, or `null`. Truncation also sets `partial: true` with `{field: "items.command_line", reason: "truncated"}`. |

Example:

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T18:00:00Z",
  "partial": false,
  "unavailable": [],
  "items": [
    {
      "pid": 1234,
      "parent_pid": 1,
      "name": "sshd",
      "state": "sleeping",
      "started_at": "2026-12-30T08:15:00Z",
      "resident_bytes": 12582912,
      "virtual_bytes": 167772160,
      "cpu_time_ms": 45230,
      "owner": null,
      "command_line": null,
      "command_line_truncated": false
    }
  ],
  "page": { "limit": 100, "returned": 1, "next_cursor": null, "truncated": false }
}
```

Partial honesty: the identity read differs by platform.
On Linux the identity (name, parent, state) comes from
`/proc/<pid>/stat` itself, so a process that exits — or
cannot be read, or is malformed — between enumeration and
that read is omitted with one aggregated
`{field: "items", reason: ...}` entry (`source_unavailable`
for a vanished process, `permission_denied` for a
permission failure, `invalid_source_data` for malformed
source data). On Windows the snapshot has already captured
pid, parent and name, so a process that exits or cannot be
opened (including an exited PID) is retained as a degraded
row: the snapshot fields stand and every handle-derived
field is `null` with its aggregated `items.<field>` entry,
so `partial: true`. Per-field read failures on either
platform degrade only their fields to `null` with an
aggregated `items.<field>` entry. At most 32768 processes are
collected: beyond that the result is `partial: true` with
`{field: "items", reason: "truncated"}` over the
deterministically collected subset. Wholesale source
failure (the process table cannot be enumerated at all) is
`execution_failed` with `data: null`, and deadline expiry
is `execution_timeout`; neither returns partial JSON, and
an empty list is never fabricated on failure. The
serialised `data` must fit the effective cap (128 KiB,
tightened by catalogue and policy); a page that does not
fit is `output_too_large` with no items — the server
retries with a smaller `limit`, especially with owners or
command lines included, and items are never dropped to
make a page fit.

Tick rates on Linux: `started_at` and `cpu_time_ms` need
the kernel clock-tick rate. The pure-standard-library
build exposes no sysconf-style rate query on its supported
architectures, and assuming a rate (such as 100 Hz) is
forbidden, so on Linux both fields degrade to `null` with
aggregated `{reason: "not_supported"}` entries in this
build; the conversions are exercised in tests with an
injected rate. Windows needs no rate.

Platform sources (pinned): Linux enumerates numeric
`/proc` entries and reads only `stat` and `status` per
process, plus `cmdline` when command lines are requested
and opted in, `/proc/stat` once for `btime`, and
`/etc/passwd` (4 MiB cap, parsed once) only when owners are
requested and opted in; `stat` and `status` are bounded
(64 KiB / 256 KiB) limit-reader reads parsed by
last-`)` comm cutting, split-and-count-checked fields and
exact key prefixes. `hidepid`/`ptrace_scope` restrictions
surface as missing entries or permission-degraded fields;
a `hidepid=2` host shows the agent a subset of the table.
Windows enumerates a Toolhelp32 process snapshot
(pid, parent, base name) and opens each process with
`PROCESS_QUERY_LIMITED_INFORMATION` only — never a
broader mask, never a memory read: `GetProcessTimes` for
creation and CPU counters, `GetProcessMemoryInfo` for the
working set, the native VM-counters query for virtual
size, the token only when owners are requested and opted
in, and the native command-line query class only when
command lines are requested and opted in. Handles are
closed on every path; no privilege is enabled. Protected
processes and other users' processes degrade per field
under the partial rules.

### `software.inventory`

A bounded, read-only view of machine-wide registered
software: on Windows the two machine-wide registry
uninstall views, on Linux the installed dpkg packages in
`/var/lib/dpkg/status`. Plainly: **nothing is installed,
removed or repaired; no uninstall command or string, modify
path, product code or GUID, registry subkey name, licence
or activation data, maintainer address, per-user or Store
software, portable binary, container image, or language
package is ever read, returned, logged or audited, in any
mode, under any policy opt-in; and no filesystem walk,
package-manager execution, shell or helper access exists
in its code path**. A full software list is a
vulnerability roadmap for the machine, so the command is
`sensitive-data`: a default local policy (data ceiling
`operational`) refuses it outright with
`policy_data_not_allowed`, a version 1 policy refuses it
the same way, and a format 1 catalogue cannot declare it
(`catalogue_invalid`). The command must be named exactly
in `allowed_commands`, runs in the unprivileged agent,
never contacts the helper, and needs no operator
authorisation; one attached to the job is refused
(`operator_authorisation_mismatch`). Audit entries carry
the command, code, parameter names and the
effective-parameter hash only — never a software name,
publisher, version or path. The registry timeout is 60 s
and the refill 300 s (burst 5, plus the global hourly
cap): a full-table read a few times a day, not a polling
loop. At most one execution runs at a time.

The opt-in, in plain language: the base inventory needs
the exact command allowance plus
`data.max_sensitivity: sensitive-data`. Install paths
additionally need `data.allow_install_paths: true`;
asking for them without it refuses the whole job
(`policy_data_not_allowed`) before any path is read —
never a silently redacted result. With the flag off,
`install_path` is `null` with no `unavailable` entry and
no path value is queried. Enabling this command trusts
every holder of the job-signing key with the machine's
registered software list; enable it deliberately per
machine class and leave paths off unless needed.

#### `software.inventory` parameters

| Parameter | Default | Range / vocabulary |
|---|---|---|
| `source` | `"all"` | one of `all`, `windows_registry`, `debian`, `rpm`; anything else is `parameters_invalid` |
| `limit` | `100` | integer 1..500; floats, strings, zero, negatives and values above 500 are `parameters_invalid` |
| `cursor` | `""` (absent) | opaque string of at most 512 characters minted by a previous page with the same effective `source` and `include_install_paths`; a cursor from another command, source or path setting, malformed or tampered, is `parameters_invalid`, and is checked before any backend read. `null` is not accepted in schema 1 (write `""` or omit) — the merged `service.list`/`process.list` precedent |
| `include_install_paths` | `false` | boolean; non-boolean values are `parameters_invalid`, with no coercion |

No other parameter exists: no name pattern, publisher
filter, version constraint, architecture filter or
installed-since window.

Source-selection matrix (exact): on Windows, `all` and
`windows_registry` read the registry source; `debian` and
`rpm` succeed with `items: []`, `partial: true` and
`[{field: "items", reason: "not_supported"}]`. On Linux,
`all` reads the dpkg source plus the RPM rule below;
`debian` reads dpkg only; `rpm` reads only the RPM rule;
`windows_registry` returns the `not_supported` partial
result. A source that exists but cannot be read at all
contributes no items, sets `partial: true` with
`{field: "items", reason: "permission_denied"}` or
`source_unavailable` as appropriate, and the job still
succeeds — if it was the only requested source, that
partial result is the answer rather than a failure.
Wholesale machinery failure is `execution_failed` and
deadline expiry `execution_timeout`, neither with partial
JSON.

RPM position, plainly: the RPM database is a Berkeley DB
or SQLite database, and the Go standard library contains
no reader for either (its `database/sql` is a driver
interface with no shipped driver), so this build does not
read RPM packages and does not pretend coverage. When
`source` is `rpm`, the result is `partial: true` with
`{field: "items", reason: "source_unavailable"}`. Under
`all` on Linux the same entry appears only when an RPM
database directory is present (`/var/lib/rpm` or
`/usr/lib/sysimage/rpm`, existence checked by stat only,
database files never opened); with no such directory,
`all` does not mention RPM. Debian items are still
returned under `all` either way.

#### `software.inventory` result

The envelope plus `items` and `page`. Each item has
exactly seven fields:

| Field | Type | Semantics |
|---|---|---|
| `name` | string 1..256 chars | Windows `DisplayName`; Debian `Package`. Leading/trailing whitespace trimmed, control characters replaced with `?`. An entry emptied by trimming (or without a usable name) is skipped with one aggregated `{field: "items", reason: "invalid_source_data"}` entry. Over 256 characters: truncated on a character boundary with `{field: "items.name", reason: "truncated"}`. |
| `publisher` | string ≤256 chars or `null` | Windows `Publisher` when present and non-empty after trimming. Debian: always `null` with one aggregated `{field: "items.publisher", reason: "not_supported"}` entry when any Debian item is returned — the dpkg `Maintainer` field is a person with an email address, not a publisher, and is never read into the result. A missing Windows publisher is `null` with one aggregated `source_unavailable` entry when at least one returned item lacked it. |
| `version` | string ≤128 chars or `null` | Verbatim after trimming and control replacement; never parsed, compared or normalised by the agent. Missing or empty is `null` plus aggregated `source_unavailable`; overlong truncates with `{field: "items.version", reason: "truncated"}`. |
| `architecture` | `x86` / `x86_64` / `arm64` / `null` | Windows: derived from the registry view read, never from entry data — the 64-bit view is `x86_64` on amd64 hosts and `arm64` on arm64 hosts, the 32-bit view is `x86`; a 32-bit (386) build reads the native view once as `x86`. Debian: `amd64`→`x86_64`, `arm64`→`arm64`, `i386`→`x86`, `all`→`null` with no entry (architecture-independent is known), any other or missing value→`null` plus aggregated `invalid_source_data`. |
| `source` | `windows_registry` / `debian` / `rpm` | The source that produced the item. Never `all`. |
| `installed_at` | RFC 3339 UTC or `null` | Windows `InstallDate` parsed strictly as `YYYYMMDD` at midnight UTC; a missing or unusable value is `null` plus aggregated `source_unavailable`, a present but misshapen or impossible date (including 2026‑02‑29) is `null` plus aggregated `invalid_source_data`, and no other format is guessed. Debian records no install date: always `null` plus one aggregated `{field: "items.installed_at", reason: "not_supported"}` entry when any Debian item is returned, so Debian results are always `partial: true` — partial is not failure here, and file timestamps are never substituted. |
| `install_path` | string ≤1024 chars or `null` | `null` with no entry when not requested, and no path value is read then. When requested and opted in: Windows `InstallLocation` only, trimmed and sanitised, environment references never expanded, the path never opened, stat'ed or resolved; missing or empty is `null` plus aggregated `source_unavailable`; overlong truncates with `{field: "items.install_path", reason: "truncated"}`. Debian records no install path: `null` plus one aggregated `{field: "items.install_path", reason: "not_supported"}` entry. No path is ever synthesised from a package name. |

Example:

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T18:00:00Z",
  "partial": false,
  "unavailable": [],
  "items": [
    {
      "name": "Example Agent",
      "publisher": "Example Ltd",
      "version": "1.4.2",
      "architecture": "x86_64",
      "source": "windows_registry",
      "installed_at": "2026-11-02T00:00:00Z",
      "install_path": null
    }
  ],
  "page": { "limit": 100, "returned": 1, "next_cursor": null, "truncated": false }
}
```

Deduplication runs before ordering and pagination over
the exact key: case-folded trimmed name, case-folded
publisher-or-empty, exact version-or-empty, architecture-
or-empty, and source. The survivor is the first in
source-read order (Windows 64-bit view before 32-bit
view, subkeys byte-wise ascending within a view; Debian
paragraphs in file order). The same product in both views
survives twice (architecture differs), at two versions
twice, and across sources twice; deduplication never
merges across source, version or architecture, and never
uses install path or date, so opting into paths cannot
change item identity. Ordering is total: folded name
ascending, folded publisher with nulls last, version with
nulls last, source, architecture with nulls last, using
Unicode simple folding identically on both platforms. The
cursor encodes the last returned ordering tuple bound to
command, schema, source and path flag. When that tuple
cannot fit the 512-character cursor ceiling (very long
names or publishers), the cursor instead carries the
survivor offset plus a hash of the tuple: resume finds the
hashed item, and when it is gone falls back to the minted
offset within the table, clamped to the end (an empty
next page) when the table has shrunk past it — resumption
never replays from the first page. The cursor is a
position in a live inventory, not a snapshot, so software
installed or removed between pages can duplicate or omit
entries.

Partial honesty: at most 20000 Linux items are collected
(beyond that, `partial: true` with
`{field: "items", reason: "truncated"}` over the collected
subset); Windows enumerates at most 10000 subkeys per
view. An unreadable source, malformed entries, and missing
fields each set `partial: true` with the pinned aggregated
entries (one per field and reason per result). An empty
list with `partial: false` occurs only when a source was
read and known to have no matching software. The
serialised `data` must fit the effective cap (256 KiB,
tightened by catalogue and policy); a page that does not
fit is `output_too_large` with no items.

Platform sources (pinned): Windows reads exactly
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
in the 64-bit and 32-bit views (`KEY_READ` plus the view
flag only; a 386 build reads the native view once), at
most 10000 subkeys per view, querying only `DisplayName`,
`Publisher`, `DisplayVersion`, `InstallDate`,
`SystemComponent` — skipped silently when DWORD 1, an
operating-system component — and `InstallLocation` only
when paths are requested and opted in. String values
outside the string types are unusable, never
reinterpreted; string reads are retained under an
8192-byte cap. One bad view does not stop the other.
Linux stream-parses only `/var/lib/dpkg/status` (64 MiB
file cap, read-only, never locked), retaining only
`Package`, `Status`, `Version` and `Architecture`
(matched ASCII case-insensitively) and reporting only
`Status` exactly `install ok installed`. Any duplicate
field in a paragraph, a line over 8192 bytes, a paragraph
over 64 KiB, a continuation of a retained field, or other
malformed syntax skips the paragraph with aggregated
`invalid_source_data` and parsing resynchronises at the
next blank line; continuations of skipped fields (the
normal multi-line `Description`) are consumed silently.
`/var/lib/dpkg/status.d` is not read in schema 1. Absence
of an item is never proof of absence of the software:
per-user, Store, portable and language-package software is
invisible everywhere, and RPM software is invisible until
a reader is proven and re-pinned.

### `updates.pending`

Which updates this machine already knows are pending,
how serious they are, how old that knowledge is, and
whether a reboot is pending — in one bounded, cache-honest
read. Plainly: **nothing is refreshed, downloaded,
installed, accepted or scheduled; no update scan is forced
beyond the one read-only local search on Windows; no
shell, package-manager process, helper operation or
privilege escalation exists in its code path**. On Windows
the unprivileged agent puts the Windows Update Agent
searcher offline (`Online=false`, the documented local-
state search) and searches with the fixed criteria
`(IsInstalled=0 and IsHidden=0)`; if activation or search
is denied, the result is `source: "windows_update"` with
`items: null`, never an empty list. On Linux it reads the
dpkg status file and the enumerated apt lists cache
directly and compares Debian versions in-process: a
package is pending exactly when a candidate from the
parsed lists compares strictly greater than the installed
version. That is **cache-state pending, not
installability** — holds, pins and preferences are neither
read nor applied, so a held package still reports pending
when the versions say so. The dnf/rpmdb formats (SQLite
and Berkeley DB) have no standard-library reader, so dnf
is claim-none: presence of cache evidence (stat-only)
selects `source: "dnf"` with `items: null` and
`source_unavailable`, never a fabricated zero.

The command is `operational` sensitivity with **no gated
fields**: the default v2 ceiling (and a v1 policy, whose
defaults apply) admits it when `updates.pending` is named
exactly in `allowed_commands`; a `public-machine` ceiling
refuses with `policy_data_not_allowed`. A format 1
catalogue cannot declare it (`catalogue_invalid`). It
needs no operator authorisation; one attached to the job
is refused (`operator_authorisation_mismatch`). The
merged audit schema is unchanged — command, outcome,
reason code, parameter names and hash, duration — and
carries no item count, partial flag, source enum, titles,
package names or update identifiers beyond that schema.
Rate limit is 300 s refill, burst 5, plus the global
hourly cap; at most one collection runs at a time.

#### `updates.pending` parameters

| Parameter | Default | Range / vocabulary |
|---|---|---|
| `category` | `"all"` | one of `all`, `security`, `critical`, `other`; case-sensitive, no list form; anything else is `parameters_invalid` |
| `limit` | `100` | integer 1..500 |
| `cursor` | `""` (absent) | opaque string of at most 512 characters minted by a previous page with the same effective `category` and `include_titles`; checked before any backend read. `null` is not accepted in schema 1 (merged precedent) |
| `include_titles` | `true` | boolean; when `false`, every `title` is `null` with no entry and no title is read into the result at all |

No other parameter exists — in particular no refresh,
download, install, source, package or severity parameter;
sending one is `parameters_invalid`.

#### `updates.pending` result

The envelope plus `source`, `cache_updated_at`,
`cache_age_seconds`, `reboot_pending`, `items` and
`page`. `collected_at` is the moment collection started.
`source` is `windows_update`, `apt`, `dnf` or `unknown`;
`unknown` (no enumerated source could be identified or
read) carries `items: null` — never `[]` — with
`partial: true` and `unavailable` naming `items`. An empty
`items` array means the source was read and states no
pending update under the requested category; the two are
never conflated. `cache_updated_at` is the newest mtime
among apt lists files actually parsed to completion
(Windows states no last-search time through any COM
accessor on the supported interfaces, and dnf parses
nothing, so both report `null` plus
`{field: "cache_updated_at", reason: "source_unavailable"}`);
`cache_age_seconds` is `collected_at − cache_updated_at`
clamped at 0, and `null` exactly when `cache_updated_at`
is `null`. `reboot_pending` is `true`/`false`/`null`:
Windows from the enumerated registry checks (CBS
`RebootPending` key, WindowsUpdate `RebootRequired` key,
non-empty `PendingFileRenameOperations` value — present
anywhere is `true`, all readable-and-absent is `false`,
any unreadable without a positive is `null` plus an
entry); Linux from the marker files
`/var/run/reboot-required` and `/run/reboot-required`
(present is `true`, both absent is `false`, other stat
failures are `null` plus an entry). `page` follows the
merged pagination semantics: `truncated` is true exactly
when more pages remain; the separate internal-collection
cap is signalled through `unavailable`
`{field: "items", reason: "truncated"}` plus `partial`
before pagination (merged-semantics deviation from the
issue's literal `page.truncated` cap wording).

Each item has exactly ten fields: `update_id` (Windows
`guid:revision` lowercase; apt/dnf the package name;
empty or over 256 bytes is dropped with
`{field: "items", reason: "invalid_source_data"}`, never
truncated into a colliding id), `title` (Windows only,
≤512 bytes truncated on a UTF-8 boundary with
`{field: "items.title", reason: "truncated"}`; apt/dnf
always `null` with no entry, and `null` with no entry for
every source when `include_titles` is `false`),
`category` (`security`/`critical`/`other`: Windows from
the well-known Security/Critical category GUIDs or any
MSRC severity present, then critical GUID/name, else
other; apt `security` only from a `-security` suite
pocket in the lists filename, else `other`), `severity`
(`critical`/`high`/`medium`/`low`/`none`/`unknown`:
Windows MSRC mapping case-insensitively, absent is
`unknown` never `none`; apt/dnf `unknown`),
`package_name` / `installed_version` / `available_version`
(apt/dnf only, ≤256 bytes truncated with the matching
`items.<field>` truncated entry; Windows always `null`),
`published_at` (Windows last-deployment-change time in
UTC when stated, else `null`; apt/dnf `null` with
aggregated `not_supported`), `reboot_required` (Windows
per-update `InstallationBehavior` mapping — never is
`false`, always/can-request is `true`, otherwise `null`;
apt/dnf `null` with aggregated `not_supported`), and
`source` (same enum as the top level).

Filtering by `category` happens first, then the pinned
order (category rank security→critical→other, severity
rank critical→high→medium→low→none→unknown, then
`update_id` bytewise), then the 5000-item internal cap
(first 5000 in that order), then pagination. Duplicate
`update_id`s collapse to the first in source order, with
`{field: "items", reason: "invalid_source_data"}` when
duplicates disagree on any field. The cursor encodes the
last returned ordering tuple bound to category and title
flags (offset+hash fallback beyond the 512-char ceiling,
as in `software.inventory`), is pre-validated before any
backend read, and is a position in a live source, not a
snapshot.

Deadline behaviour (deviation from `software.inventory`'s
wholesale precedent, per this issue's S9): the command
derives an internal collection deadline from the job
deadline — the parent expiry minus a render reserve
(10% of the remaining time, clamped to 5 ms…5 s and at
most half the remainder) — and the backend receives that
internal context. When the internal deadline strikes
after a source was determined, the backend returns its
well-formed partial (source-known, collected-so-far items
or `items: null`) with `{field: "items", reason:
"timeout"}`, and the command renders that partial while
the parent deadline is still ahead, so the runner accepts
it; only a deadline before source determination, a
partial that itself exceeds the cap, or expiry of the
parent deadline itself is the wholesale
`execution_timeout` refusal — the shared runner invariant
(results produced past the job deadline are discarded) is
unchanged. A synchronous Windows search cannot be
cancelled mid-flight: the internal context is checked
before it and the parent context after it. A search that
returns after the internal deadline but before the parent
deadline is still converted in full (item conversion is
bounded by the parent context); only a search overrunning
the parent deadline as well falls under the wholesale
exception above.

Platform sources (pinned): Windows creates
`Microsoft.Update.Session` in-process
(`CoCreateInstance`, CLSCTX in-proc), puts the searcher
offline, and searches with the fixed criteria above;
per update it reads only identity, title (when
requested), MSRC severity, category IDs/names, the
last-deployment-change time and installation reboot
behavior, releasing every object deterministically on one
locked OS thread. Nothing that downloads, installs,
accepts a licence, hides an update or forces a scan is
ever called. Linux reads `/var/lib/dpkg/status` (only
`Package`/`Status`/`Version`/`Architecture` retained,
only `install ok installed` packages) and enumerates
`/var/lib/apt/lists/*_Packages[.gz]` only (≤64 files,
≤16 MiB compressed per file, ≤64 MiB expanded in total,
8 KiB lines, 64 KiB paragraphs, symlinks resolved only
inside the lists directory; a torn or escaping file is
skipped with `invalid_source_data` and does not count
toward `cache_updated_at`). Candidate choice per
(package, architecture) is the maximum version by Debian
comparison, security origin winning ties. Absence of the
lists evidence is `source: "apt"` with `items: null` and
`source_unavailable`, never zero pending updates. dnf
evidence is stat-only (`/var/cache/dnf` or `/var/lib/rpm`
directory presence) and always claim-none in this build.

### `security.posture`

Seven normalised protection checks plus a local
administrator count, in one bounded read with no
pagination. Full per-platform evidence, mappings and
expected-unknown cases are documented in
[`docs/security-posture.md`](security-posture.md); the
contract summary follows. The command is `sensitive-data`
(refused under the default `operational` ceiling before
anything is collected, and by a version 1 policy), needs
no operator authorisation, and has exactly one parameter,
`include_product_names` (boolean, default `true`; any
check/product selector is `parameters_invalid`). When
`false`, product names/versions are `null` with no entry
and are never read into the result at the backend seam;
`signatures_age_seconds` is still computed when stated.

`data` is the envelope plus `checks` (exactly the seven
keys `firewall`, `realtime_protection`, `antivirus`,
`disk_encryption_system_volume`, `secure_boot`, `tpm`,
`reboot_pending`, always all present) and
`local_admin_count`. Each check carries `state`
(`enabled`/`disabled`/`unknown`/`not_applicable`),
closed-vocabulary `detail_code` or `null`,
`product_name`/`product_version` (antivirus and realtime
only, when stated and requested; 256/128-byte UTF-8
truncation with `checks.<name>.product_<field>`
`truncated` entries) and `signatures_age_seconds`
(antivirus only). An `unknown` check always carries its
`unavailable` entry; `not_applicable` only on affirmative
evidence. Timeout behaviour mirrors `updates.pending`
(internal deadline with render reserve; uncollected
checks `unknown`/`timeout`, collected checks preserved,
all-unknown is a successful partial). The merged audit
schema is unchanged: no partial flag, per-state counts,
admin count value or product strings enter audit.

Evidence summary: Windows firewall policy COM (all
current profiles enabled, else `profile_disabled`),
Security Center COM product list for antivirus/realtime
(the interface has no product-version property, and its
product-state timestamp is a locale display string rather
than a computable signature time, so version and age stay
`null`), BitLocker
always `unknown` (no non-WMI stdlib route), Secure Boot
from firmware type plus the SecureBoot registry DWORD,
TPM from TBS device info, reboot from the three enumerated
registry checks, and the Administrators count from the
local-group API with names/SIDs discarded in memory.
Linux: firewall precedence is firewalld (no file
evidence — D‑Bus only, never affirms), then the ufw state
file, then no remaining file evidence → `unknown` (kernel
presence is not consulted), realtime `not_applicable`/`no_platform_concept`,
antivirus `unknown`/`not_supported`, encryption from the
`/proc/mounts` root chain plus `/etc/crypttab` (plain
partition disabled, crypttab-backed mapper enabled,
everything else unknown), Secure Boot from the efivars
variable with absent EFI interface as the legacy evidence,
TPM from sysfs, reboot markers, and the local-files-only
administrator count from `/etc/passwd` plus
`/etc/group` (`sudo`/`wheel`), names discarded after
counting. No rule, key, name, SID, UID, PCR or exclusion
value is ever returned, logged or audited.

### `certificates.inventory` and `session.list`

Two sensitive-data inventories with no pagination on
`session.list` and cursor pagination on
`certificates.inventory`; full per-platform evidence,
mappings and bounds are documented in
[`docs/certificates-sessions.md`](certificates-sessions.md).
Both are refused under the default `operational` ceiling
before anything is collected, and by a version 1 policy.

`certificates.inventory` parameters are exactly `store`
(`machine` default, `trust`, `system`, `all`),
`expiring_within_days` (optional, presence-aware, 0..3650;
`0` means expired or expiring now only, boundary inclusive),
`limit` (1..500, default 100) and `cursor` (at most 512
characters, bound to store and expiry filter and validated
before any store is read; `null` is `parameters_invalid`).
Items carry exactly the nine pinned fields with
fingerprint ordering (`not_after`, fingerprint, store rank),
and the machine's own active identity certificate is silently
excluded before filtering, counting and pagination — a
resolution failure there fails closed with `items: null`
rather than emitting an unexcluded list.

`session.list` has exactly one parameter,
`include_identity` (boolean, default `false`), gated by the
`allow_session_identity` policy opt-in: a request without the
opt-in refuses the whole job at the gated-field step before
any session evidence is read, and identity is never read when
not requested. The result is the envelope plus `summary`
(`total`, `active`, `locked`, `disconnected`, `remote`) and
`items` of exactly five fields, capped at 500 in start-time
order with the summary counted over the full pre-cap set.
The marshalled result is byte-budgeted to the effective
output ceiling (the tightest of policy, catalogue and the
32768-byte registry cap) by dropping tail items with a
`truncated` entry — preserving the order prefix and the
full-set summary — and is wholesale `output_too_large`
only when even the empty result exceeds the ceiling.
Timeout behaviour mirrors `security.posture`: an internal
deadline with render reserve and collected evidence
preserved as a partial; a source-known zero-read result
renders the all-null partial while the parent deadline is
live, and wholesale `execution_timeout` happens only on
parent expiry. The merged audit schema is unchanged.

### `logs.query`

A bounded, paginated log query over enumerated sources
only; the full contract — parameter and result tables,
per-platform source mapping, policy examples, the
no-redaction warning and partial-result guidance — is
documented in [`docs/logs-query.md`](logs-query.md).
Sensitive-data classification: refused under the default
`operational` ceiling (metadata included) and by a
version 1 policy, before any log source is touched.

Parameters are exactly `source` (`system` default;
`security`, `application`, `auth`, `journal`),
`window_seconds` (60..86400, default 3600, the half-open
window ending at execution start), `min_level`
(`warning` default; `debug`, `info`, `error`,
`critical`), `limit` (1..200, default 100), `cursor`
(string, at most 512 characters, bound to the effective
filters and the fixed first-page window; `null` is
`parameters_invalid`) and `include_message` (boolean,
default `false`), gated by **both** the
`allow_log_messages` policy opt-in and the
`sensitive-data` ceiling. The effective `source` must
additionally be an exact member of `logs.allowed_sources`
(default `[system]`), else `policy_data_not_allowed`
before any backend call. The server selects among enums
only; no XPath, pattern, channel, provider or path string
is ever accepted from a job.

The result is the envelope plus `source`, `window_start`,
`window_end`, `items` and `page`. Items carry exactly
`timestamp`, `source`, `level`, `event_id`, `provider`,
`message` and `message_truncated`; `message` is null
unless messages were requested and opted in, and no
redaction is performed or claimed in any mode. Order is
timestamp descending with the pinned nulls-last
tiebreaks; the byte cap shortens the page from the end
with a resumable cursor. Pagination is position
resumption over the fixed first-page window (no snapshot
isolation). Windows reads only system properties unless
messages are allowed; Linux reads bounded tails of the
enumerated files only. `journal` is an honest partial on
both platforms in version 1. Timeout behaviour mirrors
the sibling inventories: an internal deadline preserving
collected evidence as a partial, and wholesale
`execution_timeout` with no invented page on parent
expiry. The merged audit schema is unchanged, and no
source, provider, event identifier or message value ever
enters it.

### Platform sources and matrix

| Topic | Linux | Windows |
|---|---|---|
| Logical CPUs | `runtime.NumCPU()` (host-visible) | `GetSystemInfo` (`dwNumberOfProcessors`), falling back to `runtime.NumCPU()` |
| CPU counters | Aggregate `cpu` line of `/proc/stat` (user, nice, system, idle, iowait, irq, softirq, steal; guest fields excluded to avoid double counting). Busy = total − idle − iowait | `GetSystemTimes` (idle, kernel, user; kernel includes idle). Busy = kernel + user − idle, total = kernel + user |
| Load averages | `/proc/loadavg`, first three fields parsed as exact decimal milli integers, bounded | None exist natively: all three fields `null`/`not_supported` on every result. Performance counters are not used to imitate load average |
| Memory | `/proc/meminfo` `MemTotal`, `MemAvailable`, `SwapTotal`, `SwapFree` (KiB × 1024, overflow-checked). Without `MemAvailable` (kernels older than 3.14) available falls back to the documented `MemFree + Buffers + Cached` estimate; without those too, no memory number is published (`source_unavailable`) | `GlobalMemoryStatusEx` (`ullTotalPhys`, `ullAvailPhys`, `ullTotalPageFile`, `ullAvailPageFile`) |
| Swap / pagefile | `SwapTotal` / `SwapTotal − SwapFree`; `0`/`0` means no swap | Approximation of pagefile-backed commit capacity, because Windows exposes the commit limit, not a clean pagefile size, to unprivileged callers: `swap_total = max(0, ullTotalPageFile − ullTotalPhys)`, `swap_used = clamp((ullTotalPageFile − ullAvailPageFile) − memory_used, 0, swap_total)`. If `ullTotalPageFile < ullTotalPhys` or the arithmetic is inconsistent, both fields are `null`/`invalid_source_data`, never fabricated zeroes; a consistent total of 0 is `0`/`0` |
| Volume enumeration | `/proc/self/mountinfo`: the agent's **own mount namespace** — a containerised agent sees its namespace, not the host's. Bounded (1 MiB, 4096 lines), octal-escape decoding, malformed lines skipped with one aggregate `invalid_source_data` entry | `GetLogicalDriveStringsW` (bounded buffer, strict UTF-16 decoding) classified by `GetDriveTypeW`: fixed/RAM disk → `local`, remote → `network`, removable/CD-ROM → `removable`, unknown/no-root → `unknown` with no-root entries skipped |
| Volume kind extras | Pseudo-filesystems excluded by type (`proc`, `sysfs`, `devpts`, `cgroup`, `cgroup2`, `securityfs`, `debugfs`, `tracefs`, `mqueue`, `hugetlbfs`, `configfs`, `fusectl`, `pstore`, `bpf`, `autofs`, `binfmt_misc`, `ramfs`, `devtmpfs`, `efivarfs`, `nsfs`); `overlay` and `tmpfs` are included as `local`, unknown types as `unknown`. Network types: `nfs`, `nfs4`, `cifs`, `smb3`, `afs`, `ceph`, `glusterfs`, `fuse.sshfs`. Removable from `/sys/dev/block/<major>:<minor>/removable` with parent-device fallback; unreadable means `unknown`, not a guess. Bind mounts deduplicated by device + filesystem + total capacity, keeping the lexicographically smallest mount point for ID derivation | Filesystem and read-only flag from `GetVolumeInformationW` (`FILE_READ_ONLY_VOLUME`); volume GUID path from `GetVolumeNameForVolumeMountPointW` for ID derivation when available, else drive root + filesystem. **Volumes mounted only as folders without a drive letter are not enumerated in schema 1**; empty removable/optical drives included explicitly yield null capacities with `source_unavailable` |
| Capacity | `statfs`: total = blocks × fragment size, free = `f_bavail` × fragment size, used = total − `f_bfree` × fragment size; read-only from mount options | `GetDiskFreeSpaceExW` (free available to caller, total, total free); used = total − total free; quota-aware free space is caller-relative |
| Interface enumeration (`network.interfaces`) | `net.Interfaces()` + per-interface `Addrs()` in the agent's **own network namespace**; prefix lengths derived from the returned masks where unambiguous (a non-contiguous mask omits the address as `source_unavailable`) | `GetAdaptersAddresses` (`iphlpapi.dll`, AF_UNSPEC, flags skip anycast/multicast + include gateways) with a bounded 1 MiB sizing loop; the returned buffer is walked with bounds checks on every pointer and length, adapter count capped, treating the buffer as untrusted |
| Interface kind / state | Kind precedence loopback (flag) → wifi (`wireless`/`phy80211` under `/sys/class/net/<name>`) → virtual (`/sys/devices/virtual/net/<name>`) → ethernet (6-byte hardware address) → `unknown`. State from `/sys/class/net/<name>/operstate` with the flags fallback only when sysfs is absent; unreadable evidence degrades to `unknown`, never fails the command. Names are validated (bounded, no separators, no `..`, no controls) before any path is built from them | `IfType` → kind (`ETHERNET_CSMACD` → ethernet, `IEEE80211` → wifi, `SOFTWARE_LOOPBACK` → loopback, tunnel/PPP/WWAN/WiMAX/IEEE1394 → virtual, else `unknown`); `OperStatus` → state by the pinned closed map. Friendly name (strict UTF-16) is the item name; adapter GUID derives the ID; unicast `OnLinkPrefixLength` gives prefix lengths (255 sentinel = not provided) |
| Default gateways | Default lines only of `/proc/net/route` (destination `00000000`, gateway little-endian hex, matched by interface name) and `/proc/net/ipv6_route` (destination `::/0`); on-link defaults contribute nothing, all other lines are ignored without being stored; bounded files, strict parsers, fuzzed | The adapter gateway list returned with the include-gateways flag; only default gateways are ever listed by this API |
| DNS servers | `nameserver` lines only of `/etc/resolv.conf` (bounded, strict IP parsing, comments and search domains ignored, never stored). System-wide: repeated on each non-loopback item; loopback gets `[]`. A stub resolver is reported as configured | Per-adapter DNS server list from the same `GetAdaptersAddresses` buffer |
| Interface counters / MTU | MTU from `net.Interface`; counters from `/sys/class/net/<name>/statistics/{rx,tx}_bytes`, strict unsigned decimal parsers; missing/unreadable degrades per field (`permission_denied` vs `source_unavailable`) | MTU from the adapter record; counters from `GetIfEntry2` (`MIB_IF_ROW2` InOctets/OutOctets, by interface LUID) with the struct pinned by size/offset assertions for amd64/arm64; a failed call degrades counters to `source_unavailable`, never fails the item. No ARP (`GetIpNetTable`), forward-table, TCP/UDP-table or WLAN API is referenced (proven by a symbol test); no cgo, WMI or PowerShell |
| Service enumeration (`service.list` / `service.status`) | System bus `/run/dbus/system_bus_socket` (AUTH EXTERNAL, Hello), standard-library D-Bus wire client with a 16 MiB message cap enforced before allocation. List calls `Manager.ListUnits` + `Manager.ListUnitFiles` joined on the bare `.service` name (descriptions parsed and discarded); status calls `Manager.GetUnit` then `Properties.Get` for `ActiveState`, `SubState`, `UnitFileState`, `MainPID`, `ExecMainStatus`, `ActiveEnterTimestamp`, `InactiveEnterTimestamp` only. No other method is ever called | SCM opened with `SC_MANAGER_CONNECT \| SC_MANAGER_ENUMERATE_SERVICE` only; `EnumServicesStatusEx` restricted to `SERVICE_WIN32` + `SERVICE_STATE_ALL` with a buffer grown under a 4 MiB ceiling (buffer treated as untrusted: counts and pointers bounds-checked, display names validated for position and discarded). Each service is opened with `SERVICE_QUERY_STATUS \| SERVICE_QUERY_CONFIG` only, read via `QueryServiceStatusEx` + `QueryServiceConfig` plus a best-effort `QueryServiceConfig2` delayed-auto-start query; handles closed on every path, deadline checked between services. No start/stop/configure access is ever requested |
| Service coverage limits | `.service` units only; at most 10000 collected entries | `SERVICE_WIN32` only (no drivers in schema 1); at most 10000 collected entries; `state_since` always `null`/`not_supported` |
| Security posture (`security.posture`) | Bounded reads of enumerated files only: `/etc/ufw/ufw.conf` (firewalld has no file evidence — D‑Bus only — and kernel module presence is not consulted), `/proc/mounts` + `/etc/crypttab`, the SecureBoot efivariable under `/sys/firmware/efi/efivars`, `/sys/class/tpm/*/device/tpm_version`, `/var/run/reboot-required` + `/run/reboot-required`, and `/etc/passwd` + `/etc/group` for the UID‑0/sudo/wheel count (names discarded after counting). Realtime is `not_applicable`; antivirus is `unknown`/`not_supported` — absence is never proof of absence | Firewall policy COM (`HNetCfg.FwPolicy2`, current profiles only), Security Center product-list COM (antivirus: state + signature status; no version property and only a display-string state timestamp, so version/age stay null; realtime from the same products), BitLocker always `unknown` (no non-WMI stdlib route), Secure Boot from `GetFirmwareType` + the `UEFISecureBootEnabled` registry DWORD, TPM from `Tbsi_GetDeviceInfo`, reboot from the three enumerated registry checks, Administrators count from `NetLocalGroupGetMembers` (group resolved by well-known SID) with names/SIDs discarded in memory. All COM on one locked thread with deterministic release |
| Certificates (`certificates.inventory`) | `trust`: first existing of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt` (PEM `CERTIFICATE` blocks only; other blocks ignored and never retained, malformed certificate blocks invalid-and-skipped, a bundle with no certificate blocks is invalid evidence). `system`: the bundle's paired directory (else first existing readable candidate directory), regular `.pem`/`.crt` files only with symlink containment inside the resolved directory, each file PEM-or-DER. `machine` is `not_supported` (`items: null` alone; an entry alongside the other stores under `all`). Bounds: bundle 8 MiB/10000 blocks, 2000 files, 1 MiB per file, 32 MiB total, 256 KiB per DER; `private_key_present` is `null`/`not_supported` whenever any item is returned. The agent's active identity certificate is silently excluded in every store; the previous generation is not | LocalMachine stores `MY` (machine), `ROOT` (trust) and `CA` (system) opened read-only through CryptoAPI; DER copied under the 256 KiB bound with contexts freed. Key presence is a size-only property probe using the errno captured from the probe call itself (present → `true`, documented not-found → `false`, access denied → `null` with `permission_denied`, any other error → `null` with `source_unavailable`); no key is opened, used or exported and no provider/container name is read. Store-open failures degrade per store (`permission_denied` for access denied) |
| Sessions (`session.list`) | Logind state files under `/run/systemd/sessions` when that directory exists (empty or unreadable included — never a utmp fallback then); only `UID`, `TYPE`, `CLASS`, `STATE`, `ACTIVE`, `SEAT`, `TTY`, `REMOTE`, `REALTIME` consumed, start time from `REALTIME` microseconds only, identity by UID through `/etc/passwd` only when opted in (the `USER` value is never used). Absent directory: utmp fallback `/var/run/utmp` then `/run/utmp` (384-byte `USER_PROCESS` records; user field never decoded into a retained value, host content never emitted), else all-null `not_supported`. Bounds: 10000 files, 64 KiB per file, 8192 bytes per line, 4 MiB utmp, 1 MiB passwd | Terminal Services level-0 enumeration plus one per-session session-info-ex query supplying lock flags (lock state; unreadable is `unknown`, never assumed unlocked) and the Level-1 logon time (`started_at`; the dedicated logon-time class is documented to always return `ERROR_NOT_SUPPORTED` and is never queried), client protocol type (kind), and — only under the `allow_session_identity` double opt-in — user/domain names. Session name never emitted; client address/name and program classes never queried; every buffer freed. Enumeration failure is all-null (`permission_denied` for access denied) |
| Logs (`logs.query`) | Bounded tail reads of enumerated files only (`syslog`→`messages`, `auth.log`→`secure`, plus the single plain `.1` sibling when coverage requires it; compressed rotations never opened): `lstat` regular-file/symlink-containment refusal for devices, FIFOs, directories and escapes; 16 MiB tail, 200000 lines, 8192 bytes per line; one inconsistency retry then `source_unavailable`. Two fuzzed parsers (RFC 3164 with year inference, RFC 3339) with PRI/keyword level determination; hostname discarded; `event_id` always null; `journal` is `source_unavailable` in version 1. Message remainder copied into the result only when requested and opted in | `EvtQuery` (+`EvtNext`/`EvtRender`/`EvtFormatMessage`/`EvtClose`) in `wevtapi.dll` through stdlib lazy bindings over the fixed `System`/`Security`/`Application` channels, `auth` restricted to the compiled logon/logoff ID set; XPath compiled locally from enums and window only (level-0-as-info encoded explicitly), reverse direction, 10000-candidate cap; system properties only unless messages are allowed and opted in. `journal` is `not_supported`. Access denied is a `permission_denied` partial, never elevation |
| Pending updates (`updates.pending`) | `/var/lib/dpkg/status` (installed `Package`/`Version`/`Architecture` retained) compared in-process against `/var/lib/apt/lists/*_Packages[.gz]` candidates (JSON-free bounded streaming, gzip via stdlib, ≤64 files / ≤16 MiB compressed each / ≤64 MiB expanded total, symlink-contained, security pockets by `-security` suite segment) with full Debian version comparison; `cache_updated_at` is the newest mtime among lists files parsed to completion. dnf is claim-none: stat-only evidence (`/var/cache/dnf`, `/var/lib/rpm`) selects `source: "dnf"` with `items: null`/`source_unavailable` because the rpmdb formats have no stdlib reader. Reboot marker stat'ed at `/var/run/reboot-required` and `/run/reboot-required` | Windows Update Agent COM in-proc session (`Microsoft.Update.Session`), searcher put **offline** (`Online=false`) before the fixed `(IsInstalled=0 and IsHidden=0)` search; per update only identity (`guid:revision`), title (when requested), MSRC severity, category IDs/names, last-deployment-change time and installation reboot behavior are read, every object released on one locked thread. No download/install/EULA/hide/refresh call exists. Reboot state from the three enumerated `KEY_READ` registry checks (CBS `RebootPending`, WindowsUpdate `RebootRequired`, `PendingFileRenameOperations`). No last-search-time accessor exists, so `cache_updated_at` is `null` with an entry |
| Software enumeration (`software.inventory`) | `/var/lib/dpkg/status` only, streamed read-only under a 64 MiB cap; only `Package`/`Status`/`Version`/`Architecture` retained (case-insensitive names), only `install ok installed` reported; malformed paragraphs skipped with resync at the next blank line; at most 20000 items. RPM database directories are stat'ed for existence only (`/var/lib/rpm`, `/usr/lib/sysimage/rpm`) and never read — no stdlib BDB/SQLite reader exists, so RPM reports `source_unavailable` per the pinned rule | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` in the 64-bit and 32-bit views (`KEY_READ` + view flag only; 386 builds read the native view once), at most 10000 subkeys per view; queries only `DisplayName`, `Publisher`, `DisplayVersion`, `InstallDate`, `SystemComponent` (+ `InstallLocation` only when paths are requested and opted in) under an 8192-byte retained cap; architecture derived from the view and the agent binary architecture. No other key or value is ever queried; subkey names order the walk and are never emitted |
| Process enumeration (`process.list`) | Numeric `/proc` entries; per process `stat` (identity, state, CPU ticks, start ticks) + `status` (`VmRSS`, `VmSize`, effective `Uid`) only, plus `cmdline` (8192-byte cap) only when requested and opted in; `/proc/stat` `btime` once; `/etc/passwd` (4 MiB, once) only when owners are requested and opted in. Tick-derived fields degrade `not_supported` (no pure-stdlib tick rate; see the command section) | Toolhelp32 snapshot (`TH32CS_SNAPPROCESS`, pid/parent/base name), then per process `PROCESS_QUERY_LIMITED_INFORMATION` only: `GetProcessTimes`, `GetProcessMemoryInfo` (working set), native VM-counters query (virtual size), token + `LookupAccountSid` only when owners are requested and opted in, native command-line query class (8192-byte cap; `not_supported` where unavailable) only when requested and opted in. No broader access mask, no target-memory read, no privilege |

Linux text sources are read unprivileged with size caps (256 KiB for
`/proc` files) and strict parsers: non-UTF8 or control bytes, overflow
and malformed lines degrade only the affected fields to
`invalid_source_data`, never panic and never fabricate numbers.
Windows uses standard-library `syscall` lazy DLL bindings only — no
cgo, no WMI, no PowerShell. Volume-ID derivation inputs are
platform-specific (Linux: device major:minor + filesystem + mount
point; Windows: volume GUID path or drive root + filesystem), so IDs
are not comparable across platforms and are stable only best-effort
on either.

### Catalogue and policy examples

Format 1 catalogues cannot declare these commands
(`catalogue_invalid`); upgrade agents first, then publish format 2:

```json
{
  "id": "system.resources",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "operational",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 10,
  "max_output_bytes": 16384,
  "parameters": {
    "type": "object",
    "properties": {
      "sample_window_ms": {"type": "integer", "minimum": 0, "maximum": 1000}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```json
{
  "id": "storage.volumes",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "operational",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 10,
  "max_output_bytes": 65536,
  "parameters": {
    "type": "object",
    "properties": {
      "include_mount_paths": {"type": "boolean"},
      "include_network_volumes": {"type": "boolean"},
      "include_removable_volumes": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```json
{
  "id": "network.interfaces",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "operational",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 10,
  "max_output_bytes": 65536,
  "parameters": {
    "type": "object",
    "properties": {
      "include_mac_address": {"type": "boolean"},
      "include_ip_addresses": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```json
{
  "id": "service.list",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "operational",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 15,
  "max_output_bytes": 131072,
  "parameters": {
    "type": "object",
    "properties": {
      "state": {"type": "string", "enum": ["all", "running", "stopped", "failed", "unknown"]},
      "limit": {"type": "integer", "minimum": 1, "maximum": 500},
      "cursor": {"type": "string", "max_length": 512}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```json
{
  "id": "service.status",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "operational",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 10,
  "max_output_bytes": 16384,
  "parameters": {
    "type": "object",
    "properties": {
      "service_name": {"type": "string", "min_length": 1, "max_length": 128}
    },
    "required": ["service_name"],
    "additional_properties": false
  }
}
```

```json
{
  "id": "process.list",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "sensitive-data",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 15,
  "max_output_bytes": 131072,
  "parameters": {
    "type": "object",
    "properties": {
      "limit": {"type": "integer", "minimum": 1, "maximum": 500},
      "cursor": {"type": "string", "max_length": 512},
      "sort": {"type": "string", "enum": ["pid", "memory_desc", "cpu_desc"]},
      "include_owner": {"type": "boolean"},
      "include_command_line": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```yaml
version: 2
mode: read-only
allowed_commands:
  - system.resources
  - storage.volumes
  - network.interfaces
  - service.list
  - service.status
data:
  max_sensitivity: operational   # sensitive-data additionally allows include_mac_address requests
  allow_mount_paths: false   # true also allows include_mount_paths requests
```

A machine that allows the base process inventory (both
opt-ins still off), and the same machine additionally
opting into owners:

```yaml
version: 2
mode: read-only
allowed_commands:
  - process.list
data:
  max_sensitivity: sensitive-data
  allow_process_owner: false
  allow_process_command_line: false
```

```yaml
version: 2
mode: read-only
allowed_commands:
  - process.list
data:
  max_sensitivity: sensitive-data
  allow_process_owner: true      # owners only; command lines stay withheld
  allow_process_command_line: false
```

```json
{
  "id": "software.inventory",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "sensitive-data",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 60,
  "max_output_bytes": 262144,
  "parameters": {
    "type": "object",
    "properties": {
      "source": {"type": "string", "enum": ["all", "windows_registry", "debian", "rpm"]},
      "limit": {"type": "integer", "minimum": 1, "maximum": 500},
      "cursor": {"type": "string", "max_length": 512},
      "include_install_paths": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```yaml
version: 2
mode: read-only
allowed_commands:
  - software.inventory
data:
  max_sensitivity: sensitive-data
  allow_install_paths: false   # true also allows include_install_paths requests
```

```json
{
  "id": "updates.pending",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "operational",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 60,
  "max_output_bytes": 262144,
  "parameters": {
    "type": "object",
    "properties": {
      "category": {"type": "string", "enum": ["all", "security", "critical", "other"]},
      "limit": {"type": "integer", "minimum": 1, "maximum": 500},
      "cursor": {"type": "string", "max_length": 512},
      "include_titles": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```yaml
version: 2
mode: read-only
allowed_commands:
  - updates.pending
data:
  max_sensitivity: operational   # the v2 default already admits this command
```

```json
{
  "id": "security.posture",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "sensitive-data",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 30,
  "max_output_bytes": 65536,
  "parameters": {
    "type": "object",
    "properties": {
      "include_product_names": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```yaml
version: 2
mode: read-only
allowed_commands:
  - security.posture
data:
  max_sensitivity: sensitive-data   # required: the default operational refuses this command
```

```json
{
  "id": "certificates.inventory",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "sensitive-data",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 30,
  "max_output_bytes": 131072,
  "parameters": {
    "type": "object",
    "properties": {
      "store": {"type": "string", "enum": ["machine", "trust", "system", "all"]},
      "expiring_within_days": {"type": "integer", "minimum": 0, "maximum": 3650},
      "limit": {"type": "integer", "minimum": 1, "maximum": 500},
      "cursor": {"type": "string", "max_length": 512}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```json
{
  "id": "session.list",
  "schema_version": 1,
  "risk": "read-only",
  "data_sensitivity": "sensitive-data",
  "platforms": ["linux", "windows"],
  "max_timeout_seconds": 10,
  "max_output_bytes": 32768,
  "parameters": {
    "type": "object",
    "properties": {
      "include_identity": {"type": "boolean"}
    },
    "required": [],
    "additional_properties": false
  }
}
```

```yaml
version: 2
mode: read-only
allowed_commands:
  - certificates.inventory
  - session.list
data:
  max_sensitivity: sensitive-data   # required: the default operational refuses these commands
  allow_session_identity: false     # set true only if session.list identity is wanted
```

A catalogue may only tighten these declarations (smaller timeout or
output cap, fewer platforms); anything wider is `catalogue_invalid`.
Conformance vectors are in
[`spec/contracts/`](../spec/contracts/) (`resources-vectors.json`,
`volumes-vectors.json`, `interfaces-vectors.json`, plus the
catalogue, policy, pipeline and capability vectors — including the
`service.list` / `service.status` catalogue and capability vectors,
plus the `process.list` catalogue and capability vectors,
plus the `certificates.inventory` and `session.list`
catalogue and capability vectors).

## Local checks and signed outbound events

Declarative local checks and the `POST /v1/events` delivery
protocol are specified in
[docs/local-checks-events.md](local-checks-events.md): the nine
compiled check types and their exact parameters, the
`checks.allowed_types` gate, the state machine, the fifteen-field
event, DSSE batch caps (50 events, 256 KiB), the six-field
acknowledgement partition, idempotence by event id plus payload
hash, the persistent bounded queue (1000 events, 16 MiB), and the
`events_v1` server opt-in (amended pin A above). Checks execute
nothing, contact no helper, and emit enumerated codes and integer
metrics only.

## Compatibility and rollout order

**Upgrade agents first**, then publish format 2 catalogues or deploy
version 2 policies.

| Combination | Behaviour |
|---|---|
| new agent, format 1 catalogue, version 1 policy | works, defaults apply |
| old agent, format 2 catalogue | `catalogue_invalid`, keeps last good catalogue |
| old agent, version 2 policy | `policy_invalid`, refuses everything |
| new agent, old server | works if the server ignores unknown capabilities |
| new server, old agent | no `command.*` capability: assume no support |
| new agent, server without `events_v1` opt-in | checks evaluate locally; events queue under the cap rules; nothing is sent and the heartbeat shape is unchanged |

Vectors are in [`spec/contracts/`](../spec/contracts/).

## Phase 4B service control and reboot (issue #70)

Four commands consume the long-operation contract in
[docs/long-operations.md](long-operations.md). All are
catalogue format 2 only: a format 1 declaration of any of
the four is `catalogue_invalid` (only `system.info` and
`service.restart` are grandfathered). Heartbeat capabilities
`command.service.start.v1`, `command.service.stop.v1`,
`command.system.reboot.v1` and
`command.system.reboot_cancel.v1` announce compiled code and
authorise nothing; `operations.v1` plus server opt-in still
gate every long admission.

### `service.start` and `service.stop`

Sensitive `service_control` operations (burst 1, 60-second
refill, 120-second admission timeout). Parameters are
exactly `{service_name}` with the shared bare-name grammar
(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$`, never a display
name, suffix, slash or leading dash); violations are
`parameters_invalid` at pipeline step 12. Gating, in order:
`allowed_commands`, mode `operate`, data sensitivity, exact
`sensitive_services` membership (the list is **shared with
`service.restart`**: allowlisting a service exposes it to
restart, start and stop alike), then the compiled
critical-service denylist — both latter refusals are
`policy_sensitive_not_authorised` with the authorisation
unconsumed. The denylist (agent pipeline step 12b and again
helper-side at registration, where it is `helper_rejected`)
is: Linux `sealrun`, `sealrun-helper`,
`sealrun-update-rollback`, `dbus` and every `systemd-`
prefix name; Windows, case-insensitively for the denylist
only, `Sealrun`, `SealrunHelper`, `RpcSs`, `RpcEptMapper`,
`DcomLaunch`, `LSM`, `PlugPlay`, `Power`, `ProfSvc`, `SamSs`,
`SENS`, `gpsvc`, `UserManager`, `EventLog`, `Dhcp`,
`Dnscache`, `LanmanServer`,
`LanmanWorkstation`, `Netlogon`, `NTDS`, `Kdc`,
`TrustedInstaller`, `wuauserv`, `WinDefend`, `mpssvc`, `BFE`,
`CryptSvc`. `w32time` is deliberately not denylisted (clock
risk documented in the threat model). The denylist does
**not** apply to `service.restart`; that asymmetry is a
recorded follow-up decision, not an oversight to widen
silently.

Admission returns the six-field operation envelope with
state `running`, `cancellable: false`. Progress phases are
`queued`, `dispatching`, `waiting_state`, `verifying`,
`terminal`, with `percent: null` always. The terminal update
`result` is exactly `{result, reason_code, detail}`; the
`detail` enumeration is `already_running`, `already_stopped`,
`started`, `stopped`, `service_not_found`, `service_masked`
(Linux), `service_disabled` (Windows start),
`service_start_failed`, `service_stop_failed`,
`os_authorisation_denied`, `service_state_timeout`. The
prior-state table (already-target succeeds with no control
call, masked/disabled fail with no control call,
transitional entry waits with no second control call,
settled non-target dispatches once normally (after a helper
restart, a waiting-state-phase record settled opposite may
receive one further call within the deadline, while a
dispatching-phase record never re-dispatches), deadline expiry
while transitional is terminal `outcome_unknown` —
never re-dispatched, never force-killed) is specified in
the issue and proven against fake drivers in
`TestServiceControlPriorStateTable`. If the helper
allowlist is tightened after admission, the execution-time
re-check on refresh terminalises the operation `failed`
with reason `helper_rejected` and detail
`os_authorisation_denied`. A `service.restart`
job naming a service with a non-terminal `service_control`
operation is refused `operation_conflict` at step 12,
before its authorisation is verified or reserved.

### `system.reboot`

Sensitive `system_reboot` operation (burst 1, 30-second
admission timeout). Parameters are closed:
`delay_seconds` integer 60..604800 (default 300) and
`reason_code` one of `maintenance`, `updates`,
`operator_request` (default `operator_request`); defaults
are materialised into the canonical effective parameters
before hashing, so omitting a default and spelling it are
the same authorisation. There is no free-text field and no
server-supplied execute time: `execute_at` is admission
time plus the effective delay, must fall inside a policy
v3 maintenance window (empty windows refuse
`maintenance_window_closed`), and the effective delay must
not exceed policy `reboot.max_delay_seconds` (refused
`policy_sensitive_not_authorised`, never clamped). Default
policy therefore refuses reboot twice over: no window is
configured until the administrator writes one deliberately.
The reboot singleton is held until terminal or cancelled;
a second reboot is `operation_conflict` — cancel first,
then admit anew (replacement is forbidden).

At admission the agent records only the SHA-256 of the
boot identity (Linux `/proc/sys/kernel/random/boot_id`
contents; Windows `BootTime` from `NtQuerySystemInformation`
rendered as decimal 100-ns intervals since 1601). Execution
is presentation-driven: at `execute_at` the agent
re-loads policy, confirms the window still contains
`execute_at`, and only then presents `window_confirmed` to
the helper, which re-checks its allowlist and initiates
(logind `Reboot(false)` on Linux; `InitiateSystemShutdownEx`
with mapped reason flags and no OS free delay on Windows).
If the window no longer contains `execute_at`, the agent
terminates the operation `failed` /
`maintenance_window_closed` with detail `window_closed`
itself. Stopping the agent is therefore an effective local
veto on a scheduled reboot — the intended power balance.
After return, a changed boot identity proves the reboot:
`succeeded` with detail `rebooted`. Unchanged inside the
1800-second proof window the operation stays
`running`/`awaiting_return` (silence then is expected, not
failure); unchanged past it is terminal `outcome_unknown`
with `execution_timeout` and detail `reboot_not_proven`,
unless helper proof converts it. Terminal `detail` values:
`rebooted`, `cancelled`, `window_closed`,
`os_authorisation_denied`, `initiation_failed`,
`reboot_not_proven`.

### `system.reboot_cancel`

The single `operate` command with helper access (burst 5,
10-second refill, no operation family). Parameters are
exactly `{operation_id}` in lowercase hyphenated UUIDv4
form (`parameters_invalid` otherwise, checked at step 12).
It requires `allowed_commands` membership, mode `operate`
(else `policy_operate_not_authorised`) and the data gate;
an attached operator authorisation is
`operator_authorisation_mismatch`. There is no window and
no concurrency slot. Standalone local execution is refused
`operation_channel_unavailable` like the long commands:
operation state is a managed-mode contract, and local
administrator cancellation outside the protocol (stop the
agent, remove the window or allowlisting, or use OS
tooling directly) always remains possible.

Outcomes: unknown `operation_id` refuses
`operation_not_found`; a non-reboot or non-`scheduled`
operation refuses `operation_not_cancellable`; a helper
refusal (the initiation race at `execute_at`) also maps to
`operation_not_cancellable` and the reboot proceeds; an
ambiguous helper outcome ends the operation
`outcome_unknown`/`execution_failed` and the job fails
`execution_failed`. Cancellation and initiation serialise
on the helper: exactly one winner persists. On success the
operation persists `scheduled` -> `cancelling` ->
`cancelled` and the job result data is exactly
`{schema_version: 1, operation_id, state: "cancelled",
cancelled_at}` with `cancelled_at` an RFC 3339 UTC
seconds timestamp. A redelivered cancel job returns the
stored result with no second helper call; a second
distinct cancel after success is
`operation_not_cancellable`. The original reboot
authorisation is consumed at admission and never refunded.

## Phase 4B process termination (issue #71)

`process.terminate` is a sensitive `process_terminate`
operation (burst 1, 30-second refill, 60-second admission
timeout, 16 KiB output ceiling). It is catalogue format 2
only: a format 1 declaration is `catalogue_invalid`.
Heartbeat capability `command.process.terminate.v1`
announces compiled code and authorises nothing;
`operations.v1` plus server opt-in still gate every long
admission.

### Parameters and identity

Parameters are exactly `pid`, `process_name`, `started_at`,
`force` and optionally `session_id`:

- `pid`: required integer 2..4194304. PID 0 and 1 are
  `parameters_invalid`; there is no negative (process-group)
  form.
- `process_name`: required string, 1..256 code points,
  valid UTF-8, no `/` or `\`, no control character, not `.`
  or `..`, no leading or trailing space. Comparison is
  exact and bytewise with no case folding. Copy the name
  from a fresh `process.list` row exactly: on Linux that is
  the kernel `comm` truncated to 15 visible characters, and
  the truncated form is the only form that can match there.
- `started_at`: required string of exactly 20 characters,
  RFC 3339 UTC at second precision ending in `Z`, year at
  least 2000, at most 300 seconds in the future. A
  `process.list` row with `started_at: null` cannot be
  terminated through Sealrun at all; there is no null or
  unknown-start form.
- `session_id`: optional integer 0..4294967295. Omitting it
  is the (only) no-session-constraint form; an explicit
  `null` is `parameters_invalid` (the merged schema subset
  rejects null property values). When supplied it must
  equal the native session identifier re-read at action
  time — a platform-native value whose meaning differs
  between Linux (session leader PID) and Windows
  (`ProcessIdToSessionId`); the two are not comparable
  across platforms. `process.list` returns no session
  identifier.
- `force`: optional boolean, default `false`, materialised
  before hashing, so omitting it and spelling `false` are
  the same authorisation. `force: true` authorises one
  forced escalation in the normal sequence after the
  graceful attempt (subject only to the bounded
  crash-before-persist residual below, which can add one
  further forced invocation against the same re-verified
  instance in the admitted-record 30-second window), never
  skips it, and needs all three
  independent yeses (operator
  authorisation binding, agent policy
  `process.allow_force`, helper `allow_force_terminate`).

Unknown fields, duplicate keys, wrong types and
out-of-range values are `parameters_invalid`. No other
parameter exists: no signal choice, path, command line,
owner, reason, ticket, delay or post-kill action.

The identity tuple is (`pid`, `process_name`, `started_at`,
and `session_id` when supplied). It holds exactly when a
native re-read yields the same base name bytewise, a start
time truncating to the same UTC second, and the same native
session identifier when supplied. Truncation to the second
is deliberate: a process that exits and whose PID is reused
within the same second by a new process of the same name
and session is indistinguishable by this identity; the
allowlist, the operator authorisation and the helper
re-read bound that residual risk. Identity is verified
three times (agent at admission, helper at dispatch, helper
again immediately before each mechanism); every verification
is a hard gate, and a mismatch means nothing dies.

**Linux start-time degradation, stated plainly.** The pure
standard-library build has no sysconf-style tick-rate query,
so merged `process.list` emits `started_at: null` on Linux
for every process, and both identity readers degrade the
same way: a real Linux `started_at` is always unverifiable
here, every real Linux admission refuses with
`process_identity_mismatch`, and nothing is signalled. The
mechanics are proven against fake backends with injected
tick rates; adopting a tick-rate source (for example
`AT_CLKTCK` from `/proc/self/auxv`) together in
`process.list` and both identity readers is future work, not
part of this command. No rate is ever assumed.

### Gating and refusal order

Steps 0–11 are unchanged (catalogue format 2 consistency,
`allowed_commands`, mode `operate`, `data.max_sensitivity:
sensitive-data`). Policy versions 1 and 2 refuse this
command through the empty defaults below. At step 12b,
before any platform read: the shared grammar runs first
(`parameters_invalid`), then exact `sensitive_processes`
membership for `process_name` (bytewise; a name with a space
or longer than 64 characters can never be allowlisted and
always refuses `policy_sensitive_not_authorised`), then
`process.allow_force` when `force` is true (same code).
Steps 13–20b are unchanged. At step 20g — after the
long-operation gate (channel, window (none), lock) and
before authorisation reservation — the agent re-reads the
identity natively and proves the target disjoint from the
agent process and every agent ancestor (at most 64 steps):

- mismatch, absent or unreadable identity:
  `process_identity_mismatch`, authorisation unconsumed;
- critical or protected target:
  `policy_sensitive_not_authorised`, authorisation
  unconsumed.

A lock or channel refusal therefore always beats an
identity refusal, and no refusal at 20g consumes the
authorisation. The family lock is per identity tuple
(`process_terminate:` plus PID, `started_at`,
`process_name` and `session_id` when supplied, hashed): a
second admission for the same tuple while non-terminal is
`operation_conflict` with its authorisation unconsumed.
No maintenance window is required (an empty window list
never blocks termination — windows are not a kill control).

Critical and protected processes are refused at admission
and again in the helper, whatever any allowlist or
authorisation says: PID 0/1; Sealrun's own processes (agent
and its ancestors at admission; helper, agent peer and both
ancestry chains in the helper; a cycle, unreadable link or
overlong walk refuses); Linux kernel threads (PF_KTHREAD
flag or parent PID 0 — the helper read set is
`/proc/<pid>/stat` only, never a command-line probe) and
the enumerated truncated Linux names `init`, `systemd`,
`kthreadd`, `systemd-journal`, `systemd-udevd`,
`systemd-logind`, `dbus-daemon` plus the prefixes
`kworker/`, `ksoftirqd/`, `migration/`, `rcu_`, `watchdog/`,
`kcompactd`, `khugepaged`; and the enumerated Windows names
`System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`,
`winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe`,
`fontdrvhost.exe`, `Memory Compression`, `Secure System`.
Comparison is bytewise. A generic service host such as
`svchost.exe` is refused finally for this command: stop the
service through `service.stop` instead. Listing a critical
name in an allowlist is valid configuration that simply
never takes effect for that name; do not list one.

When `session_id` is omitted, ownership by another user
does not by itself refuse the operation: terminating an
allowlisted process owned by another user is by design,
bounded by the exact-name allowlists (agent policy and
helper `allowed_processes`) and the operator authorisation.
Owner identity is never read, returned or audited. Warning:
allowlisting a generic name (a language runtime, a shell
interpreter, `sshd`) allowlists every instance of that name,
including instances other users started, subject to identity
and authorisation per instance. Allowlist only
workload-specific names, and review `sensitive_processes`
and `allowed_processes` together.

### Admission, progress and terminal outcomes

Admission returns the six-field operation envelope with
state `running`, `execute_at` = admission time,
`cancellable: false`. No PID, name, session or force value
appears in the envelope. Progress phases are `queued`,
`signalling`, `waiting_exit`, `forcing`, `terminal`, with
`percent: null` always. The terminal `result` is the merged
outcome object `{result, reason_code, detail}`; `detail` is
exactly one of the following, with `reason_code` null on
success:

| detail | state | reason_code | meaning |
|---|---|---|---|
| `terminated_graceful` | `succeeded` | null | Graceful mechanism sent after identity re-verification; the instance then exited inside the graceful wait. |
| `terminated_forced` | `succeeded` | null | Graceful failed or was unavailable, force authorised and allowed, one forced mechanism invoked in the normal sequence after identity re-verification (bounded crash-before-persist residual below excepted), instance exited inside the forced wait. |
| `already_exited` | `succeeded` | null | After reservation the instance was already gone (or zombie) before any signal; nothing signalled. |
| `identity_mismatch` | `failed` | `process_identity_mismatch` | Helper re-read before the first signal did not match; nothing died. |
| `refused_critical` | `failed` | `helper_rejected` | Critical/protected check refused after reservation; nothing died. |
| `graceful_unavailable` | `failed` | `execution_failed` | No graceful mechanism exists (Windows process without an applicable top-level window) and forced escalation was not authorised or not allowed; nothing died, no silent escalation. |
| `timeout_still_running` | `failed` | `execution_timeout` (signal-permission sub-case: `execution_failed`) | Instance still running with matching identity after every authorised mechanism and wait. |
| `outcome_unknown` | `outcome_unknown` | `execution_failed` | Crash/helper loss/state uncertainty after intention without proof; never re-executed. |

Whether a forced mechanism was invoked is encoded by
`detail` wherever provable on the wire (`terminated_forced`
means one forced invocation happened in the presenting run;
the bounded crash-before-persist residual below can add
one further forced invocation against the same re-verified
instance in the admitted-record window); for
`timeout_still_running` and `outcome_unknown` the wire
claims neither way, and the invocation count is asserted at
the backend seam in tests. There is no `force_used` field.
A refresh whose execution-time allowlist re-check fails
(the helper allowlist was tightened after registration)
terminalises `failed`/`helper_rejected` with detail
`refused_critical` — the same pinned detail, no ninth
detail — and the backend is never invoked for that refresh.
Other operations keep their merged
`os_authorisation_denied` detail on that path;
`terminate_process` does not.

Linux mechanics: identity from `/proc/<pid>/stat` only
(comm between first `(` and last `)`, ppid, session field,
PF_KTHREAD flag, state, starttime) plus `/proc/stat`
`btime`, all under the tick-rate degradation above.
Graceful is one SIGTERM to the single positive PID (never a
group). The backend never blocks: the 20-second graceful
wait and the 5-second forced wait are measured from the
dispatch timestamps kept in memory and evaluated at each
agent re-presentation (at the agent's ≥5-second cadence),
so escalation and exit proof happen at the first
presentation after the relevant wait expires — up to about
5 seconds of granularity beyond the 20s/5s waits, with no
finer poll in between. Exit is proven by absence, zombie
state, or a changed start time (PID reuse). Forced (only
when authorised and doubly allowed) re-reads identity,
sends exactly one SIGKILL, then waits out the 5-second
forced wait the same way. In that normal sequence no
second signal of any kind follows; the only exception is
the bounded crash-before-persist residual stated below.
Permission failure on the signal after identity matched is
`timeout_still_running` with `execution_failed` only when
the process is then proven still running with matching
identity; otherwise `outcome_unknown`.

Windows mechanics: Toolhelp32 snapshot plus
`GetProcessTimes` through a query-limited handle, plus
`ProcessIdToSessionId` when `session_id` is supplied.
Graceful posts WM_CLOSE to each top-level window of the PID
(at most 64) and is applicable only when at least one such
window exists in a reachable session; a process with no
window, a service process, or an unreachable session window
is `graceful_unavailable` with no silent escalation. Forced
opens with exactly
`PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`,
calls `TerminateProcess` once with exit code 1, and waits at
most 5 seconds. Handles are closed on every path and never
inherited; no privilege beyond the installed helper identity
is ever enabled.

PID reuse during the graceful wait is graceful success (the
authorised instance is proven gone by the changed start,
and the reused PID is never signalled), and the same rule
holds before forced escalation: a changed start means the
earned success stands and the forced mechanism is not
invoked against the reused PID. The backend is invoked once
per presentation and never blocks: registration verifies,
re-verifies identity immediately before the graceful
mechanism and sends it (`running`/`signalling`); the next
presentation polls in `waiting_exit` and escalates once in
the normal sequence after the 20-second wait;
dispatch state is in memory by `operation_id`, and losing it
after a persisted dispatch intention terminalises
`outcome_unknown` without re-signalling. One bounded
residual remains, stated plainly: a crash after the
graceful call but before the `running`/`signalling` result
is persisted leaves the record still `admitted`/`queued`
with an empty dispatch map, indistinguishable from a
genuine first sight. A re-presentation inside the bounded
registration window (30 seconds) may therefore send one
further graceful signal to the same verified instance —
identity is still re-verified immediately before it —
while a re-presentation past that window terminalises
`outcome_unknown` without signalling. The same
admitted-record window also covers the immediate Windows
graceful-unavailable-to-force path, which goes straight to
Force while the record is still `admitted`/`queued`: a
crash after Force returns ok but before `running`/`forcing`
persists leaves `admitted` with an empty map, so one
further forced invocation against the same re-verified
instance (allowlist and criticality re-checked) is possible
only in that narrow crash-before-persist window. Persisted
dispatch intentions never re-fire after map loss. The forced path never
re-fires after map loss: a persisted `forcing` record ends
`outcome_unknown` under the map-loss guard above. A process
merely absent at recovery is never proof of success.
Recovery follows the merged
table exactly (no-intent `failed` with
`operator_authorisation_expired`, intent without proof
`outcome_unknown`); this family adds no recovery path.

There is no cancellation for this family: a cancellation
attempt refuses `operation_not_cancellable` for a known
operation and `operation_not_found` for an unknown one.
Children of a terminated process are the operating system's
and the workload's concern; this command never signals a
group or a tree.

### Policy and helper configuration

Agent policy v3 (graceful-only machine):

```yaml
version: 3
mode: operate
allowed_commands: [process.terminate]
data:
  max_sensitivity: sensitive-data
sensitive_processes: [myworkload]
process:
  allow_force: false
```

Additionally allowing forced escalation sets
`process.allow_force: true`. The helper allowlist carries
the independent veto (`allowed_processes` exact names under
the same grammar, `allow_force_terminate` boolean; absent
fields default to empty/false):

```json
{"version":1,"machine_id":"<uuid>","allowed_operations":["terminate_process"],"allowed_services":[],"allowed_processes":["myworkload"],"allow_force_terminate":false}
```

Deployment order is helper binary first, then the new
allowlist fields, then agent policy, so an older helper
never silently accepts the new operation or fields. Both
sides must say yes; either refusing is sufficient. Agent
audit carries parameter names and the canonical digest
only (never the PID, name, `started_at`, `session_id`,
owner, command line or path); the helper audits the
validated process name in its existing target field.
Installed-system proof (real termination under the packaged
unprivileged agent and installed helper identities, other
users' processes, Windows session/window behaviour, PID
reuse under real churn) is deferred to phase 4C.2.
