# Initial Storage control crosswalk

Status: candidates only, updated 2026-10-23. The Storage catalog now has stable ACG IDs under rule schema version 1, but every external mapping remains `UNVERIFIED` until the pinned definitions and Prowler 5.45.0 implementations are inspected and secure/drift cases are compared against live ARM ground truth. Do not infer a CIS control number from a similar title; the YAML framework control values intentionally remain null.

| ACG rule (schema v1) | Observed ARM/SDK property; expected state | Azure Policy built-in candidate | Prowler Azure candidate | Status |
|---|---|---|---|---|
| `ACG-STO-001` | Storage account `supportsHttpsTrafficOnly` / SDK `enable_https_traffic_only` = `true` | `Secure transfer to storage accounts should be enabled` (2.0.0) | Check ID to verify in pinned release | `UNVERIFIED` |
| `ACG-STO-002` | Storage account `minimumTlsVersion` = `TLS1_2` | `Storage accounts should have the specified minimum TLS version` (1.0.0); verify assignment parameter | Check ID to verify in pinned release | `UNVERIFIED` |
| `ACG-STO-003` | Storage account `publicNetworkAccess` = `Disabled` | `Storage accounts should disable public network access` (1.1.0) | `storage_account_public_network_access_disabled` | `UNVERIFIED` |
| `ACG-STO-004` | Blob service `isVersioningEnabled` = `true` | `Configure your Storage account to enable blob versioning` (1.0.0, Audit effect) | `storage_blob_versioning_is_enabled` | `UNVERIFIED` |

Sources: [Azure Storage Policy built-ins](https://learn.microsoft.com/azure/storage/common/policy-reference), [Prowler public network check](https://hub.prowler.com/check/storage_account_public_network_access_disabled), [Prowler blob versioning check](https://hub.prowler.com/check/storage_blob_versioning_is_enabled), [CIS Azure benchmark](https://www.cisecurity.org/benchmark/azure). Prowler Hub describes current checks, not proof of identical behavior in version 5.45.0.

## Candidates used in the live comparison (2026-12-06)

These are the mappings in `scripts/validation_mapping.json`, used for the
[live results](results-summary.md). Every entry is `PARTIAL` or
`NOT_COMPARABLE` and remains `UNVERIFIED`. Policy entries are built-in
definition names inside the ASC Default initiative; Prowler entries are 5.45.0
check IDs.

| ACG rule | Azure Policy definition | Prowler check | Live outcome |
|---|---|---|---|
| `ACG-STO-001` | `404c3081-a854-4457-ae30-26a93ef643f9` | `storage_secure_transfer_required_is_enabled` | All agree |
| `ACG-STO-002` | none (`NOT_COMPARABLE`) | `storage_ensure_minimum_tls_version_12` | ACG and Prowler agree |
| `ACG-STO-003` | `2a1a9cdf-e04d-429a-8416-3bfb72a1b26f` | `storage_account_public_network_access_disabled` | Policy missed drift (D2) |
| `ACG-STO-004` | none (`NOT_COMPARABLE`) | `storage_blob_versioning_is_enabled` | ACG and Prowler agree |
| `ACG-KV-001` | `55615ac9-af46-4a59-874e-391cc3dfb490` | `keyvault_access_only_through_private_endpoints` | All agree |
| `ACG-KV-002` | `12d4fa5e-1f9f-4c21-97a9-b99b3c6611b5` | `keyvault_rbac_enabled` | All agree |
| `ACG-KV-003` | `0b60c0b2-2dc2-4e1c-b5c9-abbed971de53` | `keyvault_recoverable` | All agree |
| `ACG-KV-004` | `1e66c121-a66a-4b1f-9b83-0fd99bf0fc2d` | `keyvault_recoverable` | All agree |
| `ACG-KV-005` | `a6abeaec-4d90-4a02-805f-6b26c4d3fbe9` | `keyvault_private_endpoints` | All agree |
| `ACG-KV-006` | none (`NOT_COMPARABLE`) | `keyvault_rbac_key_expiration_set` | Prowler `ERROR` (empty vault) |
| `ACG-KV-007` | none (`NOT_COMPARABLE`) | `keyvault_rbac_secret_expiration_set` | Prowler `ERROR` (empty vault) |
| `ACG-SQL-001` | `a6fb4358-5bf4-4ad7-ba82-2cd2f41ce5e9` | `sqlserver_auditing_enabled` | All agree |
| `ACG-SQL-002` | `abfb4388-5bf4-4ad7-ba82-2cd2f41ceae9` | `sqlserver_microsoft_defender_enabled` | ACG false positive (D1) |
| `ACG-SQL-003` | `32e6bbec-16b6-44c2-be37-c5b672d103cf` | `sqlserver_recommended_minimal_tls_version` | All agree |
| `ACG-SQL-004` | `1b8ca024-1d5c-4dec-8995-b1a932b41780` | `sqlserver_unrestricted_inbound_access` | Prowler missed drift (D3) |
| `ACG-SQL-005` | `7698e800-9299-47a6-b3b6-5a0fee576eed` | none (`NOT_COMPARABLE`) | ACG and Policy agree |
| `ACG-SQL-006` | `1f314764-cb73-4fc9-b863-8eca98ac36e9` | `sqlserver_azuread_administrator_enabled` | All agree |

`EXACT` requires matching resource scope, property, expected value, applicability and evaluated time window. Use `PARTIAL` when any of those differ, `NOT_COMPARABLE` when no sound comparator exists, and keep `UNVERIFIED` until direct review and cases are complete. Never count `PARTIAL` or `NOT_COMPARABLE` as exact agreement.
