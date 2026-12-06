# NT542 Azure Compliance Guard — Continuous Compliance and Auto-Remediation on Azure

> A command-line compliance engine for Azure Storage, Key Vault and SQL: it detects configuration drift, records append-only audit evidence, governs time-limited exceptions, detects suspicious Blob access, and fixes approved findings through a gated plan → approve → execute → verify workflow. Terraform builds the private-first lab it runs against.
>
> **Runs on Azure for Students.** The live demo used one Azure for Students subscription (about USD 100 credit) in East Asia, deployed with Terraform and destroyed the same day.

[![CI](https://img.shields.io/github/actions/workflow/status/NtQuang-23521287/NT542-CIS-Azure-Storage/ci.yml?style=flat-square&logo=githubactions&logoColor=white&label=CI)](.github/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![Azure](https://img.shields.io/badge/Azure-Storage%20%7C%20Key%20Vault%20%7C%20SQL-0078D4?style=flat-square&logo=microsoftazure&logoColor=white)](src/azure_compliance_guard/collectors/)
[![Terraform](https://img.shields.io/badge/Terraform-1.14%20%7C%20AzureRM-7B42BC?style=flat-square&logo=terraform&logoColor=white)](Terraform/)
[![Validation](https://img.shields.io/badge/Validated%20against-Azure%20Policy%20%7C%20Prowler%205.45-E5532F?style=flat-square)](docs/validation/results-summary.md)
[![Security](https://img.shields.io/badge/IaC%20scan-Trivy-1904DA?style=flat-square&logo=aqua&logoColor=white)](.github/workflows/ci.yml)

[Demo & Showcase](#demo--visual-showcase) • [Features](#implemented-features) • [Architecture](#system-architecture) • [Remediation Sequence](#remediation-sequence) • [Validation](#validation-against-azure-policy-and-prowler) • [Quick Start](#quick-start) • [Demo Guide](docs/demo.md) • [Team](#team--course-information)

---

## Demo & Visual Showcase

<p align="center">
  <img src="docs/images/phase-k/00-html-report.png" alt="ACG HTML evidence report showing compliance overview, remediation and exception lifecycle metrics, and resolved findings from the live Azure run" width="100%">
</p>

<p align="center"><strong>One redacted HTML report from the live Azure run: findings, remediation, exceptions and incidents.</strong></p>

All evidence comes from a live run on Azure for Students on 2026-12-06. IDs and account names in screenshots are blurred. **The [demo guide](docs/demo.md) lists all 16 scenarios, how to run each one, and its evidence.**

| Scenario | Evidence |
|---|---|
| Storage drift detected, then remediated and `VERIFIED` | [drift](docs/images/phase-k/33-val-drift-secure-transfer-disabled.png) → [fixed](docs/images/phase-k/38-val-fixed-secure-transfer-enabled.png); [public network](docs/images/phase-k/34-val-drift-public-network-enabled.png) → [fixed](docs/images/phase-k/35-val-fixed-public-network-disabled.png) |
| Active exception blocks remediation until revoked | [HTML report](docs/images/phase-k/00-html-report.png), [demo guide §5](docs/demo.md#5-exceptions) |
| SQL drift fixed | [activity log](docs/images/phase-k/21-full-sql-activity-log-drift-fix.png), [fixed](docs/images/phase-k/39-val-fixed-sql-public-access-disabled.png) |
| Key Vault drift fixed from the private jumpbox | [drift](docs/images/phase-k/23-full-kv-drift-public-access.png), [activity log](docs/images/phase-k/30-full-kv-activity-log-remediation.png), [fixed](docs/images/phase-k/32-full-kv-public-access-disabled.png) |
| Real Blob access found in `StorageBlobLogs`, incident escalated | [Log Analytics query](docs/images/phase-k/27-full-incident-storageblob-logs.png) |
| Comparison with Azure Policy and Prowler | [report section](docs/images/phase-k/00b-html-report-validation.png), [Policy view](docs/images/phase-k/36-policy-compliance-overview.png), [results](docs/validation/results-summary.md) |
| All screenshots | [`docs/images/phase-k/`](docs/images/phase-k/) |

## Repository Structure

```text
NT542-CIS-Azure-Storage/
  src/azure_compliance_guard/       # acg CLI: collectors, rules, remediation, exceptions, incidents, report
  Terraform/azure-minimal-storage/  # Low-cost root: Storage, Log Analytics, Blob diagnostics
  Terraform/azure-secure-storage/   # Full root: VNet, private endpoints, Key Vault, SQL, jumpbox
  Compliance/engine/                # Legacy monitor (suggests remediation only)
  scripts/                          # Sample generator, live validation comparison
  tests/                            # Unit, integration and live (excluded by default) tests
  docs/                             # Demo guide, architecture, validation, phase status, screenshots
    diagrams/                       # Editable diagram sources (HTML); exported SVGs live in docs/images/
```

## Main Modules

| Module | Purpose |
|---|---|
| `collectors/` | Read Storage through the ARM SDK, and Key Vault and SQL through scoped Azure CLI calls, into typed `ResourceState` objects. |
| `rules.py`, `rules/*.yaml` | Load and validate the schema-v1 rule catalog; evaluate facts into findings. |
| `remediation.py` | Build hashed one-field plans, check approval and preconditions, execute allow-listed actions, re-collect and verify. |
| `exceptions.py` | SQLite exception store with optimistic versions and a hash chain. |
| `monitor.py`, `incident.py` | Query `StorageBlobLogs`, classify untrusted access, revoke exceptions, verify containment. |
| `evidence.py`, `report.py` | Append-only JSONL evidence and the redacted standalone HTML report. |
| `scripts/live_validation.py` | Compare ACG with Azure Policy and Prowler against ARM ground truth. |

## Tech Stack

| Area | Stack |
|---|---|
| Engine | Python 3.14, Azure SDK for Python, Azure CLI, Azure Monitor Query, Jinja2, SQLite |
| Infrastructure | Terraform 1.14, AzureRM provider, private endpoints and private DNS, Log Analytics |
| Quality | pytest (80% coverage gate), Ruff, Trivy IaC scan, hash-locked dependencies, Dependabot |
| Delivery | GitHub Actions: offline CI, manual OIDC plan-only Azure workflow, release with SBOM and provenance |
| Comparators | Azure Policy (ASC Default initiative), Prowler 5.45.0 |

## Implemented Features

- One-shot `scan` and continuous `watch` for Storage, Key Vault, SQL or all three
- 17 YAML rules with typed assertions, severities and remediation handlers
- Remediation plans that change one field, are hashed, and expire after 15 minutes
- Approval bound to the exact plan hash; dry run; gated execution; re-collection and `VERIFIED` status
- Refusal on active exception, wrong hash, changed rule, changed resource (`STALE`) or expired plan
- Time-limited exceptions: request, activate, revoke, expire, list, verify the hash chain
- Incident detection from `StorageBlobLogs` with trusted CIDRs, deduplication and exception revocation
- Append-only JSONL evidence for every step, rendered as a redacted HTML report
- Live comparison with Azure Policy and Prowler (TP / TN / FP / FN per tool)
- Two Terraform roots: a low-cost Storage demo and a private-network full lab

## System Architecture

<p align="center">
  <img src="docs/images/architecture.svg" alt="Full Terraform root on Azure for Students: a private jumpbox and private endpoints inside the VNet, Storage, Key Vault, SQL and Log Analytics in the resource group outside it, the operator laptop reaching them through ARM, and no public data-plane path" width="100%">
</p>

The laptop reads Storage and SQL through Azure Resource Manager. Key Vault data-plane checks run from the jumpbox inside the VNet, because the vault has no public access. Scanning and remediation can use separate identities; in the live run the Storage remediator had write access only on the demo account, and only during the demo.

| Terraform root | Contents | Use |
|---|---|---|
| [`azure-minimal-storage`](Terraform/azure-minimal-storage) | Resource group, Storage, Log Analytics, Blob diagnostics | Low-cost Storage demo |
| [`azure-secure-storage`](Terraform/azure-secure-storage) | VNet, private endpoints and DNS, Storage, Key Vault, SQL, Log Analytics, private jumpbox, optional VPN gateway | Key Vault, SQL and real incident demo |

More: [architecture and pipeline](docs/architecture.md) ([pipeline diagram](docs/images/pipeline.svg)), [threat model](docs/threat-model.md).

## Remediation Sequence

<p align="center">
  <img src="docs/images/remediation-sequence.svg" alt="Remediation sequence: the operator plans, approves the exact hash and applies; acg checks the exception DB, records REJECTED or STALE when a gate fails, otherwise sets one field through ARM, collects again and records VERIFIED" width="100%">
</p>

Source: [docs/diagrams/remediation-sequence.html](docs/diagrams/remediation-sequence.html).

Execution needs every gate at once: a live Azure plan younger than 15 minutes, an approval for the exact plan hash, `ALLOW_AZURE_MUTATIONS=true`, a matching subscription, no active exception for that resource and rule, and an unchanged resource state. Azure CLI is always called with an argument list and an explicit `--subscription`, never through a shell.

## Rule Catalog

| Service | Rules | Automatic remediation |
|---|---|---|
| Storage | `ACG-STO-001` secure transfer, `002` TLS 1.2, `003` public network off, `004` blob versioning | 001, 002, 003 |
| Key Vault | `ACG-KV-001` public network off, `002` RBAC, `003` purge protection, `004` soft delete, `005` private endpoint, `006` key expiry, `007` secret expiry | 001, 002 |
| SQL | `ACG-SQL-001` auditing, `002` Defender, `003` TLS 1.2, `004` public network off, `005` private endpoint, `006` Entra admin | 003, 004 |

All other rules need manual action. Defender for SQL is always manual, because enabling it changes pricing for the whole subscription. Details: [docs/controls.md](docs/controls.md).

## Status Labels

| Area | Values |
|---|---|
| Finding severity | `WARNING`, `CRITICAL`, `ESCALATED_CRITICAL` |
| Finding status in the report | `FAIL`, `RESOLVED` |
| Remediation mode | `APPROVAL_REQUIRED`, `MANUAL_ONLY` |
| Remediation result | `DRY_RUN`, `REJECTED`, `STALE`, `EXECUTION_FAILED`, `VERIFICATION_FAILED`, `VERIFIED` |
| Exception state | `REQUESTED`, `ACTIVE`, `REVOKED`, `EXPIRED` |
| Incident verification | `PENDING`, `VERIFIED`, `FAILED` |
| Validation outcome | `TP`, `TN`, `FP`, `FN`, `NOT_COMPARABLE`, `ERROR` |
| CLI exit code | `0` no findings, `1` findings, `2` operational failure, `3` invalid input or configuration |

## Validation Against Azure Policy and Prowler

Same lab, same day, two cases (secure baseline, then three injected drifts), ground truth read from ARM. Totals over both cases:

| Tool | TP | TN | FP | FN | Not comparable | Error |
|---|---:|---:|---:|---:|---:|---:|
| ACG 0.2.0 | 3 | 29 | 2 | 0 | 0 | 0 |
| Azure Policy (ASC Default) | 2 | 23 | 0 | 1 | 8 | 0 |
| Prowler 5.45.0 | 2 | 25 | 0 | 1 | 2 | 4 |

- ACG's two false positives are one rule (`ACG-SQL-002`) counted in both cases. ACG reads only the subscription Defender plan, not the server-level setting.
- Azure Policy and Prowler each missed one drift, because their mapped check tests a narrower property.
- The Azure Policy portal showed only 20% resource compliance. That number covers all 216 benchmark policies, most of them outside these 17 rules or needing paid features. It does not measure ACG.

Details: [results](docs/validation/results-summary.md), [disagreements](docs/validation/disagreements.md), [crosswalk](docs/validation/control-crosswalk.md). All mappings are `UNVERIFIED` candidates. This project does not claim CIS coverage.

## Quick Start

### Prerequisites

- Git and Python 3.14
- For live runs only: Azure CLI, Terraform 1.14 and a dedicated, disposable Azure subscription

### 1. Clone the repository

```powershell
git clone https://github.com/NtQuang-23521287/NT542-CIS-Azure-Storage.git
cd NT542-CIS-Azure-Storage
```

### 2. Install

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-dev.lock
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\acg.exe --help
```

### 3. Run offline (no Azure needed)

```powershell
.venv\Scripts\acg.exe scan --source fixture --service all
.venv\Scripts\acg.exe scan --source fixtures/demo_environment.json --output build/evidence.jsonl
.venv\Scripts\acg.exe report --input build/evidence.jsonl --output build/report.html --redact
```

The fixtures contain drift on purpose, so `scan` exits `1`. Open `build/report.html` in a browser. A committed example is in [`docs/samples/phase-h-report.html`](docs/samples/phase-h-report.html).

### 4. Run on Azure

Follow the [demo guide](docs/demo.md): cost check, Terraform plan and apply, drift, remediation, exceptions, Key Vault and SQL, the real incident, the tool comparison, and the reviewed destroy.

### Tests and checks

```powershell
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
.venv\Scripts\python.exe -m pytest -m "not live" -q --cov=evaluator --cov=remediation --cov=incident_response --cov=azure_cli --cov-fail-under=80
terraform -chdir=Terraform/azure-minimal-storage init -backend=false -input=false -lockfile=readonly
terraform -chdir=Terraform/azure-minimal-storage validate -no-color
```

Run the Terraform checks for both roots. CI runs the same checks, plus a dependency consistency check and a Trivy IaC scan, with no Azure credentials. Contribution rules are in [AGENTS.md](AGENTS.md).

## Environment and Security

Live runs may need these local files and variables:

- `.env` or session variables: `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `RESOURCE_GROUP`, `STORAGE_ACCOUNT_NAME`, `KEY_VAULT_NAME`, `SQL_SERVER_NAME`
- `*.tfvars`, Terraform state and plan files
- The jumpbox SSH private key
- Evidence (`*.jsonl`), exception and incident databases (`*.db`), and reports built from a real subscription

None of these may be committed. `ALLOW_AZURE_MUTATIONS` defaults to `false`; set it only in the operator session that executes an approved plan. The HTML report pseudonymizes identifiers, but the raw evidence it is built from does not, so keep evidence private.

## Demo Flow

Remediation:

```text
Scan -> Drift detected -> Plan (hashed, 15 min) -> Dry run -> Approve exact hash
     -> Execute (gates) -> Re-collect -> VERIFIED -> HTML report
```

Exception and incident:

```text
Request exception -> Activate -> Remediation REJECTED -> Revoke -> Remediation VERIFIED
Blob access -> StorageBlobLogs -> Incident scan -> ESCALATED_CRITICAL -> Exception revoked -> Containment verified
```

## Current Status

- Live demo complete on 2026-12-06 for all scenarios except TLS 1.0/1.1 drift, which Azure Storage no longer accepts ([live run](docs/phase-k-live-run.md)).
- `ACG-SQL-002` gives a false positive when Defender is enabled per server instead of per subscription.
- Mappings to CIS, Azure Policy and Prowler are unverified candidates.
- Approval is a local, self-declared record, with no identity proof or signature. There is no rollback.
- Exceptions live in local SQLite and evidence in local files; there is no remote audit store.
- The full Terraform root costs money (VM, SQL, private endpoints, Log Analytics, optional VPN). Destroy it after use.

The history of each development phase is in [docs/history.md](docs/history.md).

## Future Scope

- Read server-level Defender for SQL to remove the `ACG-SQL-002` false positive.
- New rules for gaps found by Azure Policy, such as Storage shared key access and Key Vault diagnostic logs.
- Signed approvals tied to an identity, and a remote append-only audit store.
- Verified, exact mappings to CIS controls, Azure Policy definitions and Prowler checks.
- Scheduled scanning from the plan-only GitHub Actions workflow.

## Team & Course Information

- **University:** University of Information Technology (UIT, VNU-HCM), Faculty of Computer Networks and Communications
- **Course:** NT542 — Automation Scripting (class NT542.Q21), Group 08
- **Contributors:**
  - **Nguyễn Tài Quang** (23521287)
  - **Huỳnh Ngọc Ngân Tuyền** (23521753)
  - **Nguyễn Hữu Phước** (23521233)
  - **Đỗ Thái Hậu** (23520450)
- **Note:** This project is developed for learning, demonstration, and portfolio evaluation purposes.

## References

- [CIS Microsoft Azure benchmarks](https://www.cisecurity.org/benchmark/azure)
- [AzureRM provider](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs)
- [Azure SDK for Python](https://learn.microsoft.com/azure/developer/python/)
- [Azure Storage security recommendations](https://learn.microsoft.com/azure/storage/blobs/security-recommendations)
- [Prowler](https://github.com/prowler-cloud/prowler)
