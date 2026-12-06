# Validation disagreements

Status: live lab comparison of 2026-12-06 (SECURE and DRIFT cases). Comparators
were Azure Policy (the ASC Default initiative) and Prowler 5.45.0. The rule
catalog is schema v1 (ACG 0.2.0). All mappings remain `UNVERIFIED`. `ERROR`,
`NOT_APPLICABLE` and `NOT_COMPARABLE` are never rewritten as `PASS`.

## D1: `ACG-SQL-002` Defender for SQL (ACG false positive, both cases)

- Ground truth: PASS. Server-level Advanced Threat Protection is `Enabled`.
- ACG: FAIL. Policy: PASS. Prowler: PASS.
- Root cause: the ACG collector reads only the subscription Defender for SQL
  pricing tier (`Free`). It does not read the server-level setting.
- Disposition: ACG defect, open. Fix: also read the server ATP state.
  Portal evidence: `images/phase-k/22-full-sql-defender-not-enabled.png`.

## D2: `ACG-STO-003` public network access (Policy false negative, DRIFT)

- Ground truth: FAIL (`publicNetworkAccess = Enabled`). ACG: FAIL.
  Prowler: FAIL. Policy: PASS.
- Root cause: the mapped definition `2a1a9cdf-e04d-429a-8416-3bfb72a1b26f`
  checks only that the network ACL default action is `Deny`. That stayed true,
  so the policy passed while public network access was on.
- Disposition: mapping is `PARTIAL`, not a defect in either tool.

## D3: `ACG-SQL-004` SQL public network access (Prowler false negative, DRIFT)

- Ground truth: FAIL. ACG: FAIL. Policy: FAIL. Prowler: PASS.
- Root cause: `sqlserver_unrestricted_inbound_access` fails only when a
  firewall rule allows `0.0.0.0/0`. The drift enabled public access with no
  such rule.
- Disposition: mapping is `PARTIAL`, not a defect in either tool.

## Rules with no comparison

- `ACG-KV-006`, `ACG-KV-007`: Prowler returns no result for key and secret
  expiry on a vault with no keys or secrets (counted as `ERROR`). Policy has no
  mapped definition.
- `ACG-STO-002`, `ACG-STO-004`: no mapped Policy definition in ASC Default.
- `ACG-SQL-005`: no Prowler check (`NOT_COMPARABLE`).

## Findings outside the ACG catalog

Policy also flagged Storage shared key access enabled
(`storageaccountsshouldpreventsharedkeyaccess`), and many VM, VNet, SQL and
Key Vault controls with no acg rule. These are not acg false negatives,
because acg has no rule for them. They are candidates for new rules. See
[the live run](../phase-k-live-run.md) for the per-resource list.
