# Phase K live run (2026-12-06)

One Azure for Students subscription, region East Asia, two disposable Terraform
roots. Every command, exit code and timestamp is in private logs under `build/`
(not committed). Screenshots in [`images/phase-k/`](images/phase-k/) are
redacted: subscription, tenant, client and assignment IDs and account names are
blurred.

## Environments

| Root | Resource group | Used for |
|---|---|---|
| `Terraform/azure-minimal-storage` | `nt542-phase-k-g08` | Storage scan, drift, exception, remediation gates, fixture incident |
| `Terraform/azure-secure-storage` | `NT542-Group08-AUTO` | Key Vault and SQL (scenario 11), real `StorageBlobLogs` incident (scenario 26), Azure Policy/Prowler comparison |

The full root ran without the VPN gateway (`enable_vpn_gateway = false`) and
with a `Standard_B2ats_v2` jumpbox, because `B1s` was not available. The
jumpbox has a system-assigned identity, which runs Key Vault data-plane scans
and Prowler from inside the VNet.

## Scenarios run

| Scenario | Result | Evidence |
|---|---|---|
| Baseline scan and `watch` (minimal) | 0 findings | 01–05 |
| Secure transfer drift, then plan, approve and execute | `ACG-STO-001` found, fixed and `VERIFIED` | 06–09 |
| Active exception blocks remediation | `apply` exit 2; after revoke, execute succeeds | 09, lifecycle logs |
| Wrong approval hash | `approve` exit 3 | logs |
| Resource changed after plan (stale) | `apply` exit 2 | logs |
| Expired plan (> 15 min) | `apply` exit 2 | logs |
| Blob versioning drift | Plan only; approval refused (manual action) and restored by hand | 11 |
| Public network drift, then remediation | `ACG-STO-003` fixed and `VERIFIED` | 10 |
| TLS drift (scenario 7) | **Skipped.** Azure retired TLS 1.0/1.1 for Storage on 2026-02-03, so the drift cannot be set | — |
| SQL public network drift, then remediation (scenario 11) | `ACG-SQL-004` fixed and `VERIFIED` | 20, 21, 39 |
| Key Vault public access drift, then remediation from the jumpbox (scenario 11) | `ACG-KV-001` fixed | 23, 24, 29–32 |
| Real Blob access incident (scenario 26) | `StorageBlobLogs` row found; incident escalated; active network exception revoked; containment verified | 25–27 |
| Validation round with Azure Policy and Prowler | See [validation results](validation/results-summary.md) | 33–38 |

## Things to know when reading the results

- **`ACG-SQL-002` is a known false positive.** acg reads only the
  subscription-level Defender for SQL plan (Free). On this server, Advanced
  Threat Protection is Enabled at server level, so Policy and Prowler report
  PASS. See [disagreements](validation/disagreements.md).
- **The Azure Policy portal shows 20% compliance (2 of 10 resources).** This is
  expected and does not contradict the acg results. The ASC Default initiative
  (Microsoft cloud security benchmark) has 216 policies. One failing policy
  makes the whole resource non-compliant. Most failures are outside the scope
  of acg (17 rules on Storage, Key Vault and SQL) or need paid features:

  | Resource | Failed policies | Main reasons |
  |---|---:|---|
  | Jumpbox VM | 18 | Backup, JIT, disk encryption, guest configuration, vulnerability assessment, update assessment |
  | VNet | 2 | Azure Firewall, DDoS Protection (about USD 2,944 per month) |
  | SQL server | 3 | Vulnerability assessment (needs Defender), public access (drift at capture time, fixed later) |
  | Key Vault | 1 | Diagnostic logs |
  | Storage account | 2 | Shared key access enabled (no acg rule), secure transfer (drift at capture time, fixed later) |

  The figures come from the policy states exported during the drift case.
  Reaching 80% would require Defender plans, Backup, Azure Firewall and DDoS
  Protection. These cost more than the student credit allows and are outside
  the project scope. The tool comparison only uses the policies that map to the
  17 acg rules. Screenshots 36 and 37 show this view; Policy had not yet
  re-evaluated the fixes in screenshots 38 and 39.
- Role grants made only for the demo were removed after use: Key Vault
  Contributor on the jumpbox identity, and Storage Account Contributor on the
  remediator service principal.
- Results come from one lab on one day. They are not evidence of CIS coverage
  or general accuracy.

## Cleanup

Both resource groups and the remediator service principal are destroyed only
after the evidence above is captured and the destroy plans are reviewed.
