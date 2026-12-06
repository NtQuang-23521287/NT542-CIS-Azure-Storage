# Validation results summary

Status: offline baseline of 2026-10-23, plus the live lab comparison of
2026-12-06 (below). All mappings remain `UNVERIFIED`.

The schema-v1 Storage, Key Vault, and SQL catalogs were evaluated against six
sanitized fixtures whose expected results are recorded in
`tests/fixtures/validation/manifest.json`. Each service has one secure case and
one intentional-drift case. Secure cases produced no findings; drift cases
produced all 17 expected ACG rule IDs.

| Metric | Offline result |
|---|---:|
| Services | 3 |
| Cases | 6 |
| Rule-case evaluations | 34 |
| True positive | 17 |
| True negative | 17 |
| False positive | 0 |
| False negative | 0 |
| Critical false negative | 0 |
| External exact-mapping agreement | Not measured |

The rule-case denominator is 17 rules applied once to the matching secure
fixture and once to the matching drift fixture. These numbers prove only
deterministic behavior for the published fixture set. They are not evidence of
full CIS coverage, live Azure accuracy, or agreement with Azure Policy/Prowler.
Reproduce the result with:

```powershell
python -m pytest -p no:cacheprovider tests/integration/test_phase_e_validation_dataset.py -q
```

## Live lab comparison (2026-12-06)

One disposable lab (full Terraform root: one Storage account, one Key Vault,
one SQL server). Two cases were run on the same resources:

- **SECURE:** the deployed baseline.
- **DRIFT:** Storage secure transfer off, Storage public network on, and SQL
  public network on, set by hand with `az`.

Ground truth comes from ARM properties read directly (`ground_truth.py`, private).
Comparators were Azure Policy (the ASC Default initiative, after
`az policy state trigger-scan`) and Prowler 5.45.0, run on the jumpbox with
managed identity. Results come from `scripts/live_validation.py` with the
mapping in `scripts/validation_mapping.json`.

| Tool | Case | TP | TN | FP | FN | Not comparable | Error |
|---|---|---:|---:|---:|---:|---:|---:|
| ACG 0.2.0 | SECURE | 0 | 16 | 1 | 0 | 0 | 0 |
| ACG 0.2.0 | DRIFT | 3 | 13 | 1 | 0 | 0 | 0 |
| Azure Policy | SECURE | 0 | 13 | 0 | 0 | 4 | 0 |
| Azure Policy | DRIFT | 2 | 10 | 0 | 1 | 4 | 0 |
| Prowler 5.45.0 | SECURE | 0 | 14 | 0 | 0 | 1 | 2 |
| Prowler 5.45.0 | DRIFT | 2 | 11 | 0 | 1 | 1 | 2 |

How to read the table:

- ACG found all 3 drifts. Its only error is the `ACG-SQL-002` false positive,
  which appears in both cases.
- Policy and Prowler each missed one drift. In both cases the mapped check
  tests a narrower property than the acg rule.
- "Not comparable" means no sound comparator exists for that rule. "Error"
  means the tool did not evaluate it (for example, Prowler skips key and secret
  expiry checks on an empty vault). Neither is counted as PASS.
- Each miss is explained in [disagreements](disagreements.md).

All 17 mappings are still `PARTIAL` candidates and `UNVERIFIED` (see the
[crosswalk](control-crosswalk.md)). These numbers cover 17 rules on three
resources in one lab. They do not show CIS coverage or general accuracy.

### Azure Policy shows 20% compliance in the portal

The portal reports 2 of 10 resources compliant for ASC Default. This number
does not measure acg. The initiative has 216 policies, and one failure makes a
resource non-compliant. Most failures (VM backup, JIT, disk encryption, VNet
DDoS/Firewall, SQL vulnerability assessment, Key Vault diagnostic logs,
Storage shared key access) are outside the 17 acg rules or need paid Defender,
Backup, Firewall or DDoS plans. The comparison above uses only the policies
mapped to acg rules. See [the live run](../phase-k-live-run.md) for the
per-resource breakdown.
