# `security.posture` — security posture inventory

*Are this machine's basic protections actually on?*
`security.posture` answers with seven normalised checks
plus one count. It observes only; it never changes a
protection, lists a firewall rule, names an administrator,
or reads a recovery key, TPM identifier, exclusion or any
other detail that would help bypass a protection.

## Classification and enabling

The command is `read-only` in action risk but
`sensitive-data` in data sensitivity: a posture map of a
fleet is exactly what an attacker would want. It is
refused under the default policy ceiling
(`data.max_sensitivity: operational`) with
`policy_data_not_allowed` before anything is collected.
Enabling it is a deliberate local decision, per machine
or fleet policy:

```yaml
version: 2
mode: read-only
allowed_commands:
  - security.posture
data:
  max_sensitivity: sensitive-data
  # include_product_names can be set to false per job to
  # suppress product strings (signature age is still kept).
```

The registry values are: timeout ceiling 30 s, output
ceiling 65536 bytes, rate interval 300 s (burst 5, plus
the global 120/hour read-only bucket), platforms Linux
and Windows, no helper operation, and no operator
authorisation (one attached to a job is refused as a
read-only mismatch). Refusals follow the merged pipeline:
allowlist, mode, data sensitivity, parameters, rate
limit — each audited once with parameter names and the
effective-parameter hash only. The merged audit schema is
unchanged: it carries no partial flag, per-state counts,
admin count value, product name or version.

The only parameter is `include_product_names` (boolean,
default `true`). When `false`, every `product_name` and
`product_version` is `null` with no unavailable entry, no
product string is read into the result at the backend
seam, and nothing product-identifying reaches audit or
logs. `signatures_age_seconds` is still computed and
emitted under suppression. Any other parameter — a check
selector, product selector, volume or account selector —
is `parameters_invalid`. There is no pagination.

## Result shape

`data` carries the common envelope (`schema_version`,
`collected_at` at collection start, `partial`,
`unavailable`), a `checks` object with exactly seven keys
in schema order — `firewall`, `realtime_protection`,
`antivirus`, `disk_encryption_system_volume`,
`secure_boot`, `tpm`, `reboot_pending` — and
`local_admin_count`. Each check has exactly `state`
(`enabled`/`disabled`/`unknown`/`not_applicable`),
`detail_code` (closed per-check vocabulary or `null`),
`product_name`, `product_version` and
`signatures_age_seconds`. An `unknown` check always
carries an `unavailable` entry; `not_applicable` is used
only where enumerated evidence affirmatively states the
concept does not apply. Product strings are sanitised
and truncated (256/128 bytes, UTF-8 boundary) with
`truncated` entries. Signature age is `collected_at`
minus the stated signature timestamp, clamped at 0;
`null` silently when the product states no timestamp,
`null` with an entry when a stated timestamp could not
be read. All seven checks `unknown` is still a successful
partial result, not an error.

## Per-platform evidence and expected unknowns

| Check | Windows | Linux |
|---|---|---|
| `firewall` | Firewall policy COM (`HNetCfg.FwPolicy2`): `enabled` only when every current profile is enabled; any disabled profile is `disabled`/`profile_disabled`; unreadable is `unknown`. Rule contents are never read. | ufw state file (`/etc/ufw/ufw.conf`, `ENABLED=yes/no`) first; firewalld runtime state has no enumerated file evidence (D‑Bus only, not used), so it can never affirm; with no remaining file evidence the check is `unknown` (kernel module presence is not consulted: it would prove a framework exists, not that it is active). |
| `realtime_protection` | Registered antivirus product state from Security Center COM: on is `enabled`, registered-but-off is `disabled`, none registered is `unknown`/`no_product_registered`. | `not_applicable`/`no_platform_concept` — mandatory access control is not relabelled as antivirus real-time protection. |
| `antivirus` | Same Security Center evidence: `enabled` only when a product is on and reports signatures up to date; `disabled` with `signatures_stale` or `product_inactive`; unreadable is `unknown` — including Server SKUs, where the client-only product-list class is unregistered (the API documents no server support). The enumerated interface has no product-version property, and its product-state timestamp is a locale display string rather than a computable signature time, so `product_version` is `null` and signature age is `null` without an entry. | `unknown`/`not_supported` — no enumerated registration file evidence exists, and absence of a known product is never proof that no EDR is present. No process list is scanned. |
| `disk_encryption_system_volume` | **Expected `unknown`:** no non-WMI standard-library route to BitLocker state exists (the documented interfaces are WMI, which this agent never uses, and package-manager commands, which are forbidden). Registry presence is never treated as protection state. | Root backing chain from `/proc/mounts` plus `/etc/crypttab`: plain partition root is `disabled`/`protection_off`; a dm-crypt mapper root with a crypttab entry is `enabled`; LVM, RAID, overlay, container and otherwise undecidable chains are `unknown`. |
| `secure_boot` | Firmware type (`GetFirmwareType`): legacy BIOS is `not_applicable`/`legacy_bios`; on UEFI the `UEFISecureBootEnabled` registry DWORD decides enabled/disabled; other shapes are `unknown`. | The EFI `SecureBoot` variable (attribute bytes + value byte): 1 enabled, 0 disabled, malformed `unknown`/`invalid_source_data`. No EFI firmware interface at all is the enumerated legacy evidence (`not_applicable`/`legacy_bios`); an EFI directory without the variable is `unknown`. Key databases are never read. |
| `tpm` | TPM Base Services device info: version 1.2/2.0 reported is `enabled`; affirmatively not found is `disabled`/`not_present`; present with unknown version is `disabled`/`present_not_ready`; errors are `unknown`. | Sysfs TPM device presence plus a readable `tpm_version`: present+version is `enabled`, present without is `disabled`/`present_not_ready`, absent is `disabled`/`not_present`, unreadable is `unknown`. |
| `reboot_pending` | The same enumerated registry checks as `updates.pending` (CBS `RebootPending`, WindowsUpdate `RebootRequired`, non-empty `PendingFileRenameOperations`): any present is `enabled`/`reboot_required`, all readable-and-absent is `disabled`, otherwise `unknown`. | Marker files `/var/run/reboot-required` and `/run/reboot-required`: present is `enabled`/`reboot_required`, both absent is `disabled`, unreadable is `unknown`. Never `not_applicable`. |

## `local_admin_count`

Windows counts entries of the local Administrators group
through the native local-group API (the group name is
resolved from its well-known SID, so display language
does not matter), discarding every name/SID in memory
after counting; access denied is `null` with
`permission_denied`, other failures `source_unavailable`.
Linux counts distinct accounts that are UID 0 in
`/etc/passwd` or members of `sudo`/`wheel` in
`/etc/group`, reading only those two local files with
bounded strict parsing; NSS, LDAP and SSSD are never
consulted, no process is spawned, and names are discarded
after counting. Unparseable files are `null` with
`invalid_source_data`. The count covers local files
only on Linux, and is a count only everywhere: names,
SIDs and UIDs never leave the collection code. The count
is never capped, rounded or bucketed.

## Timeouts, ceilings, never-returned data

Collection runs under an internal deadline derived from
the job deadline (parent expiry minus a render reserve),
mirroring `updates.pending`: checks not yet collected at
the internal deadline are `unknown` with reason
`timeout`, collected checks keep their values, and the
partial renders while the parent deadline is still ahead.
Only a parent-deadline expiry before source determination
(or a synchronous platform call overrunning both
deadlines) is the wholesale `execution_timeout`. If the
serialised result would exceed 65536 bytes the job fails
with `output_too_large`; checks are never dropped to fit.
Never returned, logged or audited, on any platform:
firewall rules or ports, antivirus exclusions or
detection history, recovery keys or protectors, TPM
identifiers/endorsement keys/PCR values, Secure Boot key
databases, administrator names/SIDs/UIDs, and any
per-user security data. Remediation, benchmarking and
compliance scoring are future work, not this command.
