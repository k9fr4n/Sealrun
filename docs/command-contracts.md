# Command contracts

The contracts every phase 4A command consumes. The binary implements
`system.info`, `service.restart`, and the first inventory commands
`system.resources` and `storage.volumes`; no `operate` command exists
outside test code.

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

All four run on Linux and Windows. Dispatch of `service.restart` stays
additionally bounded by the helper IPC deadline. The registry is
compiled in and immutable.

Risk is `read-only`, `operate` or `sensitive`. Data sensitivity is a
separate axis: `public-machine` < `operational` < `sensitive-data`.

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
`antivirus_state` and `server_contact_age`. The log sources and check
types authorise nothing until their commands exist. Requesting a field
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
| 12b | field opt-ins and exact allowlists | `policy_data_not_allowed`, `policy_sensitive_not_authorised` |
| 13 to 20 | operator authorisation: required for `sensitive`, refused otherwise | existing codes |
| 20b | rate limit, before the authorisation is reserved | `command_rate_limited` |
| 21 | reserve and dispatch | existing codes |

`event_invalid` and `event_queue_full` are registered but have no
producer yet.

## Heartbeat capabilities

Sorted, unique, at most 128 strings of at most 96 characters. The
existing capabilities are kept, plus `platform.linux` or
`platform.windows`, `arch.amd64` or `arch.arm64`, and
`command.<id>.v<schema_version>` for each compiled command supported
on the running platform — including `command.system.resources.v1`
and `command.storage.volumes.v1` on both platforms. Catalogue and
policy do not change the list.
Servers must ignore unknown capabilities. No hostname, address, OS
string or policy content is sent. The server can tell which commands a
build supports; this is accepted.

## Result data and pagination

These are reusable helpers (`agent/internal/datacontract`).
`system.resources` and `storage.volumes` (next section) consume them;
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

Format 1 catalogues cannot declare either command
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

```yaml
version: 2
mode: read-only
allowed_commands:
  - system.resources
  - storage.volumes
data:
  max_sensitivity: operational
  allow_mount_paths: false   # true also allows include_mount_paths requests
```

A catalogue may only tighten these declarations (smaller timeout or
output cap, fewer platforms); anything wider is `catalogue_invalid`.
Conformance vectors are in
[`spec/contracts/`](../spec/contracts/) (`resources-vectors.json`,
`volumes-vectors.json`, plus the catalogue, policy, pipeline and
capability vectors).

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

Vectors are in [`spec/contracts/`](../spec/contracts/).
