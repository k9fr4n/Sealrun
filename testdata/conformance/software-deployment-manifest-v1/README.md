# Software-deployment manifest v1 conformance vectors (design only)

> **TEST-ONLY keys.** Every key below is derived deterministically from the public seed label shown in each vector file (`SHA-256(label)` as an Ed25519 seed). Anyone can reproduce the private keys. They exist only for conformance checking. **A real deployment must never trust these keys**, and no product code accepts them: there is no deployment verifier in the agent.

These vectors pin the design-only contracts in `docs/design/software-deployment.md` and `spec/protocol/README.md` section 8b. Nothing here is implemented, accepted by the shipped agent, or announced in any capability. The `rpm` valid vector is schema-valid only: no RPM detection producer exists in v1 (the rpm inventory source is always `source_unavailable`), so rpm deployment is a **no-go in v1** (go/no-go criteria 2 and 3) and must never be described as deployable.

## How the vectors are executed

The test-only validator `TestSoftwareDeploymentManifestVectors` in `spec/protocol/software_deployment_test.go` (package `protocol_test`, standard library only, imports no agent package) loads `manifests.json`, `key-sets.json`, `revocations.json` and `rescues.json` from this directory, strict-decodes each file, verifies each envelope in the pinned order from section 8b, compares the outcome and first-failure rule exactly against `expected`, and asserts that the verdict table below names exactly the vector set. There is no product parser: this validator ships in no binary and product packages cannot import it.

Each invalid vector is constructed so that every check before its pinned rule passes; the stated rule is the first failure. Valid vectors verify against the context carried in the vector (`now` is fixed at 2026-12-30T12:00:00Z). Test-key seed labels: `sealrun-test-only-deployment-root-v1`, `sealrun-test-only-deployment-signing-v1`, `sealrun-test-only-deployment-signing-revoked-v1`, `sealrun-test-only-deployment-unknown-v1`.

## Verdicts

| Vector | Outcome | Rule |
|---|---|---|
| `valid_manifest_msi_windows` | accept | accept |
| `valid_manifest_deb_linux` | accept | accept |
| `valid_manifest_rpm_linux` | accept | accept |
| `invalid_unknown_field` | reject | unknown_field |
| `invalid_missing_field` | reject | missing_field |
| `invalid_duplicate_field` | reject | duplicate_field |
| `invalid_grammar_product_id` | reject | grammar_product_id |
| `invalid_grammar_publisher_id` | reject | grammar_publisher_id |
| `invalid_grammar_source_id` | reject | grammar_source_id |
| `invalid_grammar_silent_profile_id` | reject | grammar_silent_profile_id |
| `invalid_grammar_uninstall_profile_id` | reject | grammar_uninstall_profile_id |
| `invalid_installer_platform_coupling` | reject | installer_platform_coupling |
| `invalid_arch_all_coupling` | reject | arch_all_coupling |
| `invalid_expiry_window_issued` | reject | expiry_window |
| `invalid_expiry_window_over_90d` | reject | expiry_window |
| `invalid_supersedes_not_below` | reject | supersedes_not_below |
| `invalid_detection_coupling_source_platform` | reject | detection_coupling_source_platform |
| `invalid_detection_coupling_publisher` | reject | detection_coupling_publisher |
| `invalid_detection_coupling_architecture` | reject | detection_coupling_architecture |
| `invalid_detection_coupling_version_match` | reject | detection_coupling_version_match |
| `invalid_wrong_payload_type` | reject | wrong_payload_type |
| `invalid_bad_signature` | reject | bad_signature |
| `invalid_unknown_signing_key` | reject | unknown_signing_key |
| `invalid_revoked_signing_key` | reject | revoked_signing_key |
| `invalid_revoked_manifest_hash` | reject | revoked_manifest_hash |
| `invalid_keyset_rollback` | reject | keyset_rollback |
| `invalid_revocation_rollback` | reject | revocation_rollback |
| `invalid_stale_keyset` | reject | stale_keyset |
| `invalid_stale_revocation` | reject | stale_revocation |
| `invalid_version_code_zero` | reject | grammar_version_code |
| `invalid_artifact_sha256_uppercase` | reject | grammar_artifact_sha256 |
| `invalid_artifact_size_zero` | reject | grammar_artifact_size |
| `invalid_platform_darwin` | reject | grammar_platform |
| `invalid_installer_type_exe` | reject | grammar_installer_type |
| `invalid_min_agent_leading_zero` | reject | grammar_min_agent_version |
| `invalid_min_agent_above_agent` | reject | min_agent_above_agent |
| `invalid_manifest_expired` | reject | manifest_expired |
| `invalid_manifest_not_yet_valid` | reject | manifest_not_yet_valid |
| `invalid_anti_rollback_refused` | reject | anti_rollback_refused |
| `invalid_arch_mismatch_machine` | reject | arch_mismatch |
| `invalid_platform_mismatch` | reject | platform_mismatch |
| `invalid_keyset_not_root_signed` | reject | keyset_not_root_signed |
| `invalid_revocation_not_root_signed` | reject | revocation_not_root_signed |
| `invalid_payload_oversized` | reject | payload_oversized |
| `invalid_signing_key_window` | reject | signing_key_window |
| `invalid_envelope_invalid` | reject | envelope_invalid |
| `invalid_invalid_encoding` | reject | invalid_encoding |
| `invalid_grammar_display_version` | reject | grammar_display_version |
| `invalid_grammar_arch` | reject | grammar_arch |
| `invalid_grammar_detection_name` | reject | grammar_detection_name |
| `invalid_grammar_detection_publisher` | reject | grammar_detection_publisher |
| `invalid_grammar_detection_architecture` | reject | grammar_detection_architecture |
| `invalid_grammar_detection_version_match` | reject | grammar_detection_version_match |
| `invalid_grammar_issued_at` | reject | grammar_issued_at |
| `invalid_grammar_expires_at` | reject | grammar_expires_at |
| `invalid_grammar_supersedes` | reject | grammar_supersedes |
| `invalid_grammar_detection` | reject | grammar_detection |
| `invalid_grammar_detection_inventory_source` | reject | grammar_detection_inventory_source |
| `valid_key_set` | accept | accept |
| `invalid_keyset_rollback_pure` | reject | keyset_rollback |
| `invalid_keyset_stale_pure` | reject | stale_keyset |
| `invalid_keyset_not_root_signed_pure` | reject | keyset_not_root_signed |
| `invalid_keyset_bad_signature_pure` | reject | keyset_bad_signature |
| `valid_key_set_idempotent_equal` | accept | accept |
| `invalid_keyset_invalid_pure` | reject | keyset_invalid |
| `invalid_keyset_unknown_field_pure` | reject | unknown_field |
| `invalid_keyset_expiry_window_pure` | reject | keyset_expiry_window |
| `invalid_keyset_issued_in_future_pure` | reject | keyset_issued_in_future |
| `invalid_grammar_protocol_version_pure` | reject | grammar_protocol_version |
| `invalid_grammar_key_set_version_pure` | reject | grammar_key_set_version |
| `invalid_grammar_keys_pure` | reject | grammar_keys |
| `invalid_grammar_key_id_pure` | reject | grammar_key_id |
| `invalid_grammar_public_key_pure` | reject | grammar_public_key |
| `invalid_grammar_not_before_pure` | reject | grammar_not_before |
| `invalid_grammar_not_after_pure` | reject | grammar_not_after |
| `valid_revocation` | accept | accept |
| `invalid_revocation_rollback_pure` | reject | revocation_rollback |
| `invalid_revocation_stale_pure` | reject | stale_revocation |
| `invalid_revocation_not_root_signed_pure` | reject | revocation_not_root_signed |
| `invalid_revocation_bad_signature_pure` | reject | revocation_bad_signature |
| `valid_revocation_idempotent_equal` | accept | accept |
| `invalid_revocation_invalid_pure` | reject | revocation_invalid |
| `invalid_revocation_unknown_field_pure` | reject | unknown_field |
| `invalid_revocation_window_pure` | reject | revocation_window |
| `invalid_revocation_issued_in_future_pure` | reject | revocation_issued_in_future |
| `invalid_revocation_revoked_at_after_issued_pure` | reject | grammar_revoked_at |
| `invalid_revocation_signer_self_entry_pure` | reject | signer_self_entry |
| `invalid_revocation_duplicate_entry_pure` | reject | duplicate_entry |
| `invalid_revocation_entries_unsorted_pure` | reject | entries_unsorted |
| `invalid_grammar_entries_pure` | reject | grammar_entries |
| `invalid_grammar_kind_pure` | reject | grammar_kind |
| `invalid_grammar_value_pure` | reject | grammar_value |
| `invalid_grammar_reason_pure` | reject | grammar_reason |
| `invalid_grammar_next_update_pure` | reject | grammar_next_update |
| `invalid_grammar_list_version_pure` | reject | grammar_list_version |
| `valid_rescue` | accept | accept |
| `invalid_rescue_expiry_over_24h` | reject | rescue_expiry_over_24h |
| `invalid_rescue_wildcard_scope` | reject | rescue_wildcard_scope |
| `invalid_rescue_not_root_signed` | reject | rescue_not_root_signed |
| `invalid_rescue_replayed_nonce` | reject | rescue_replayed_nonce |
| `invalid_rescue_wrong_machine` | reject | rescue_wrong_machine |
| `invalid_rescue_bad_signature` | reject | rescue_bad_signature |
| `invalid_rescue_version_order` | reject | rescue_version_order |
| `invalid_rescue_expiry_window` | reject | rescue_expiry_window |
| `invalid_rescue_expired` | reject | rescue_expired |
| `invalid_rescue_not_yet_valid` | reject | rescue_not_yet_valid |
| `invalid_grammar_from_version_code` | reject | grammar_from_version_code |
| `invalid_grammar_to_version_code` | reject | grammar_to_version_code |
| `invalid_grammar_manifest_sha256` | reject | grammar_manifest_sha256 |
| `invalid_grammar_nonce` | reject | grammar_nonce |
| `invalid_grammar_machine_scope` | reject | grammar_machine_scope |
| `invalid_grammar_machine_id` | reject | grammar_machine_id |
| `invalid_grammar_machine_ids` | reject | grammar_machine_ids |

Valid vectors end at `accept`; invalid vectors name the first-failure rule label defined in section 8b and in `docs/design/software-deployment.md` (refusal mapping to reason codes is a phase-5 re-pin; this issue mints no reason code).
