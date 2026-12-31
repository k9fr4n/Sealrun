# Command contracts

The contracts every phase 4A command consumes. They add no command:
the binary still implements `system.info` and `service.restart` only,
and no `operate` command exists outside test code.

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

Both run on Linux and Windows. Dispatch of `service.restart` stays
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
on the running platform. Catalogue and policy do not change the list.
Servers must ignore unknown capabilities. No hostname, address, OS
string or policy content is sent. The server can tell which commands a
build supports; this is accepted.

## Result data and pagination

These are reusable helpers (`agent/internal/datacontract`) with no
consumer yet; `system.info` and `service.restart` results are
unchanged.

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
