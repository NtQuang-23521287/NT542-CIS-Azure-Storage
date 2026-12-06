# Demo guide

This page lists everything the demo can show, how to run each part, and where
the evidence from the live run on 2026-12-06 is. Results and their
interpretation are in [Phase K live run](phase-k-live-run.md). Screenshots are
in [`images/phase-k/`](images/phase-k/), with IDs and account names blurred.

There are three modes:

- **Offline:** fixtures only. No Azure account, no cost.
- **Minimal:** `Terraform/azure-minimal-storage` (Storage and Log Analytics).
  Low cost.
- **Full:** `Terraform/azure-secure-storage` (VNet, private endpoints, Key Vault,
  SQL, jumpbox). Costs more; destroy it the same day.

## What you can run

| # | Scenario | Mode | How | Evidence |
|---|---|---|---|---|
| 1 | Scan Storage, Key Vault and SQL fixtures | Offline | [§2](#2-offline-rehearsal) | — |
| 2 | Build the redacted HTML report from evidence | Offline | [§2](#2-offline-rehearsal) | [sample report](samples/phase-h-report.html) |
| 3 | Plan, approve and dry-run a remediation | Offline | [§2](#2-offline-rehearsal) | — |
| 4 | Incident detection from a monitor fixture | Offline | [§2](#2-offline-rehearsal) | [Phase I status](phase-i-status.md) |
| 5 | Baseline live scan and `watch` | Minimal | [§4](#4-scan-drift-and-remediation) | 01–05 |
| 6 | Secure transfer drift → plan → approve → execute → `VERIFIED` | Minimal | [§4](#4-scan-drift-and-remediation) | 06–09, 12, 13 |
| 7 | Public network drift → fixed | Minimal | [§4](#4-scan-drift-and-remediation) | 10 |
| 8 | Blob versioning drift (manual-only action; approval refused) | Minimal | [§4](#4-scan-drift-and-remediation) | 11 |
| 9 | Refusals: wrong approval hash, resource changed after plan, expired plan | Minimal | [§4](#4-scan-drift-and-remediation) | private logs |
| 10 | Active exception blocks remediation; revoke; hash-chain check | Minimal, Full | [§5](#5-exceptions) | lifecycle in HTML report |
| 11 | TLS 1.0/1.1 drift | — | **Skipped.** Azure Storage retired TLS 1.0/1.1 on 2026-02-03 | — |
| 12 | SQL public network drift → fixed | Full | [§6](#6-full-root-key-vault-and-sql) | 20–22, 39 |
| 13 | Key Vault public access drift → fixed from the jumpbox | Full | [§6](#6-full-root-key-vault-and-sql) | 23, 24, 29–32 |
| 14 | Real Blob access → `StorageBlobLogs` → incident, exception revoked, containment verified | Full | [§7](#7-real-blob-incident) | 25–27 |
| 15 | Comparison with Azure Policy and Prowler (secure and drift cases) | Full | [§8](#8-comparison-with-azure-policy-and-prowler) | 28, 33–38; [results](validation/results-summary.md) |
| 16 | Reviewed destroy and post-destroy checks | Minimal, Full | [§9](#9-cleanup) | private logs |

Numbers in the Evidence column are screenshot prefixes in `images/phase-k/`.

## 1. Prerequisites and cost gate

Use Python 3.14 with the locked dependencies, Terraform 1.14.x, Azure CLI, and a
dedicated lab subscription. The scanner uses a read-only identity; the
remediator uses a separate write identity scoped to the demo resources (see
[Phase J operations](phase-j-operations.md)). Terraform state lives in its own
private Storage container, outside the demo resource groups, or it is lost
during cleanup.

Before any live `plan` or `apply`:

1. Run `acg doctor` and `az account show --subscription <subscription-guid>`.
   Use the same GUID in `AZURE_SUBSCRIPTION_ID`, `ARM_SUBSCRIPTION_ID` and
   `TF_VAR_subscription_id`. `doctor` does **not** check credit, SKU, quota or
   price.
2. In Azure Cost Management, check remaining credit, spend and forecast. Set a
   budget alert if available; an alert does not cap spending.
   ([Student costs](https://learn.microsoft.com/en-us/azure/education-hub/navigate-costs),
   [budget alerts](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/cost-mgt-alerts-monitor-usage-spending))
3. Check that the region offers the SKUs you need and that the resource
   providers are registered. The full root also needs `Microsoft.Sql`,
   `Microsoft.KeyVault`, `Microsoft.Compute` and `Microsoft.Network`.
4. Check that the target resource group does not exist yet, and choose
   globally unique Storage and Key Vault names. The `Owner` and `ExpiresOn` tags
   are reminders only; nothing deletes resources automatically.

## 2. Offline rehearsal

```powershell
acg doctor
acg scan --source fixture --service all
acg scan --source fixtures/demo_environment.json --output build/evidence.jsonl
acg report --input build/evidence.jsonl --output build/report.html --redact

acg remediation plan --source fixture --service storage --finding ACG-STO-001 --output build/plan.json
$plan = Get-Content build/plan.json -Raw | ConvertFrom-Json
acg remediation approve --plan build/plan.json --approver '<your-name>' --confirm-hash $plan.plan_hash --output build/approval.json
acg remediation apply --plan build/plan.json --dry-run
```

The fixtures contain drift on purpose, so `scan` exits `1`. Output files must
not already exist. A fixture plan can never be executed against Azure. For the
incident fixture flow, follow [Phase I status](phase-i-status.md). Also validate
both Terraform roots offline:

```powershell
terraform -chdir=Terraform/azure-minimal-storage init -backend=false -input=false -lockfile=readonly
terraform -chdir=Terraform/azure-minimal-storage validate -no-color
```

## 3. Minimal Azure deployment

Use a fresh PowerShell session. Keep real `.tfvars`, backend settings, plans and
state out of Git.

```powershell
$env:AZURE_SUBSCRIPTION_ID = '<lab-subscription-guid>'
$env:ARM_SUBSCRIPTION_ID = $env:AZURE_SUBSCRIPTION_ID
$env:TF_VAR_subscription_id = $env:AZURE_SUBSCRIPTION_ID
$env:TF_VAR_resource_group_name = 'nt542-phase-k-<suffix>'
$env:TF_VAR_storage_account_name = '<globally-unique-name>'
$env:RESOURCE_GROUP = $env:TF_VAR_resource_group_name
$env:STORAGE_ACCOUNT_NAME = $env:TF_VAR_storage_account_name
$env:TF_VAR_location = '<verified-region>'
$env:TF_VAR_owner = '<owner-id>'
$env:TF_VAR_expires_on = '<YYYY-MM-DD>'
$env:ARM_USE_AZUREAD = 'true'
$env:ARM_USE_CLI = 'true'
az group exists --subscription $env:AZURE_SUBSCRIPTION_ID --name $env:TF_VAR_resource_group_name
terraform -chdir=Terraform/azure-minimal-storage init -input=false -lockfile=readonly -backend-config="resource_group_name=<state-rg>" -backend-config="storage_account_name=<state-account>" -backend-config="container_name=<state-container>" -backend-config="key=nt542-phase-k-minimal.tfstate" -backend-config="use_azuread_auth=true" -backend-config="use_cli=true"
terraform -chdir=Terraform/azure-minimal-storage plan -out=../../build/phase-k-minimal.tfplan
```

Stop unless `az group exists` returns `false`. The plan must create only the
resource group, Storage account, Log Analytics workspace and Blob diagnostic
setting, with no updates or deletions. After the owner approves that plan, run
`terraform -chdir=Terraform/azure-minimal-storage apply ../../build/phase-k-minimal.tfplan`.

The minimal Storage account has public network access disabled and no private
endpoint. ARM scanning works, but a laptop cannot read or write Blobs, so a real
incident needs the full root (§7).

## 4. Scan, drift and remediation

Set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` for the
read-only scanner, then scan the baseline:

```powershell
acg scan --source azure --service storage --output build/live-evidence.jsonl
```

Inject one drift at a time from a separate operator session, in the dedicated
lab only:

```powershell
az storage account update --subscription $env:AZURE_SUBSCRIPTION_ID -g $env:RESOURCE_GROUP -n $env:STORAGE_ACCOUNT_NAME --https-only false
az storage account update --subscription $env:AZURE_SUBSCRIPTION_ID -g $env:RESOURCE_GROUP -n $env:STORAGE_ACCOUNT_NAME --public-network-access Enabled
```

Scan again and confirm `ACG-STO-001` or `ACG-STO-003`. Then switch to the
remediator identity and run the workflow, adding `--evidence` so every step is
recorded:

```powershell
acg exception init --db build/exceptions.db
acg remediation plan --source azure --service storage --finding ACG-STO-001 --output build/plan.json --evidence build/live-evidence.jsonl
$plan = Get-Content build/plan.json -Raw | ConvertFrom-Json
acg remediation apply --plan build/plan.json --dry-run --evidence build/live-evidence.jsonl
acg remediation approve --plan build/plan.json --approver '<reviewer>' --confirm-hash $plan.plan_hash --output build/approval.json --evidence build/live-evidence.jsonl
$env:ALLOW_AZURE_MUTATIONS = 'true'
acg remediation apply --plan build/plan.json --approval build/approval.json --exceptions-db build/exceptions.db --execute --evidence build/live-evidence.jsonl
acg report --input build/live-evidence.jsonl --output build/live-report.html --redact
```

Plan, approve and execute within 15 minutes. The reviewer checks the resource
ID, before state, desired state, expiry and hash. To show the refusals
(scenario 9): approve with a wrong `--confirm-hash` (exit `3`), change the
resource after planning (exit `2`), or execute after the plan expires (exit
`2`). Versioning (`ACG-STO-004`) is manual-only: the plan is created but
approval is refused, so restore it by hand. Never leave a drift in place.

## 5. Exceptions

```powershell
acg exception request --db build/exceptions.db --resource-id <storage-arm-id> --resource-name <name> --rule-id ACG-STO-003 --owner <owner> --reason "<reason>" --ticket <id> --minutes 60 --evidence build/live-evidence.jsonl
acg exception activate --db build/exceptions.db --id <id> --expected-version 1 --approved-by <approver> --evidence build/live-evidence.jsonl
acg exception verify-chain --db build/exceptions.db
```

While the exception is active, `remediation apply --execute` for the same
resource and rule exits `2`. Revoke it with `acg exception revoke` and execute
again. In Git Bash, set `MSYS_NO_PATHCONV=1` so ARM IDs are not rewritten as
paths. Argument details: [Phase G status](phase-g-status.md).

## 6. Full root: Key Vault and SQL

The full root needs an SSH public key for the private jumpbox (RSA; ed25519 is
rejected) and the subscription ID. The live run disabled the VPN gateway and
used `Standard_B2ats_v2`, because `B1s` was not available in the region.

```powershell
ssh-keygen -t rsa -b 4096 -f "$env:USERPROFILE\.ssh\nt542_jumpbox"
$env:TF_VAR_jumpbox_ssh_public_key = (Get-Content "$env:USERPROFILE\.ssh\nt542_jumpbox.pub" -Raw).Trim()
$env:TF_VAR_subscription_id = $env:AZURE_SUBSCRIPTION_ID
terraform -chdir=Terraform/azure-secure-storage plan -var enable_vpn_gateway=false -var jumpbox_vm_size=Standard_B2ats_v2 -out=../../build/full.tfplan
```

Review and apply the plan as in §3. Keep the private key out of Git and state.

- **SQL** is scanned from the laptop through ARM:
  `acg scan --source azure --service sql` with `SQL_SERVER_NAME` set. Drift with
  `az sql server update --enable-public-network true`, then plan, approve and
  execute `ACG-SQL-004` as in §4.
- **Key Vault** data-plane checks (key and secret expiry) need the VNet. The
  live run installed `acg` on the jumpbox, logged in with its managed identity
  (`az login --identity`) and ran `acg scan --source azure --service key-vault`
  through `az vm run-command invoke`. The jumpbox identity has Key Vault Reader
  and resource group Reader. Remediating `ACG-KV-001` also needs a temporary
  Key Vault Contributor grant. Remove that grant afterwards. New role
  assignments took about 20 minutes to apply.

## 7. Real Blob incident

1. Request and activate a network exception for `ACG-STO-003` on the Storage
   account (§5).
2. From the jumpbox, read and write a Blob with its managed identity
   (`az storage blob ... --auth-mode login`). The jumpbox has Storage Blob Data
   Contributor and reaches the account through its private endpoint.
3. Wait until the operations appear in `StorageBlobLogs` (about 5 minutes in
   the live run).
4. Run the scan with the workspace **customer ID** (GUID), not its ARM ID:

```powershell
acg incident scan --source azure --workspace-id <workspace-customer-id> --account <storage-name> --resource-id <storage-arm-id> --trusted-cidr <trusted-cidr> --exceptions-db build/exceptions.db --state-db build/incident-state.db --evidence build/incident-evidence.jsonl
acg incident verify --source azure --resource-id <storage-arm-id> --event-key <event-key> --evidence build/incident-evidence.jsonl
```

Choose a trusted CIDR that excludes the jumpbox subnet, so the access counts as
untrusted. The scan escalates the incident, revokes the matching active
exception and proposes containment. Changing Azure still needs its own plan and
approval (§4).

## 8. Comparison with Azure Policy and Prowler

For each case (secure baseline, then drift):

1. Record ground truth: read the ARM properties for the 17 rules into a JSON
   file with `captured_at`, `resources` and `notes`.
2. Run `acg scan` for Storage, SQL and (from the jumpbox) Key Vault with
   `--output` to one JSONL file.
3. Run `az policy state trigger-scan -g <rg>`, wait for it to finish, then
   `az policy state list -g <rg> -o json > policy.json`.
4. Run Prowler on the jumpbox (installing it on Windows fails on long paths):
   `prowler azure --managed-identity-auth --subscription-ids <id> --checks <mapped checks> --output-formats json-ocsf`.
   Add a swap file on small VMs.
5. Compare:

```powershell
python -m scripts.live_validation --case-id ACG-VAL-LIVE-DRIFT --mapping scripts/validation_mapping.json --ground-truth <truth.json> --acg-evidence <acg.jsonl> --policy-states <policy.json> --prowler <prowler.json> --evidence-out <validation.jsonl> --markdown-out <validation.md> --prowler-version 5.45.0 --policy-source "ASC Default initiative"
```

Append the validation JSONL to the evidence file and rebuild the report. Read
the [results](validation/results-summary.md) and
[disagreements](validation/disagreements.md) before presenting the numbers.
The portal's overall compliance percentage covers all benchmark policies, not
these 17 rules.

## 9. Cleanup

Collect all evidence and screenshots first. For each root:

```powershell
az group show --name <rg> --query tags -o json
az resource list --resource-group <rg> --query "[].type" -o tsv
terraform -chdir=<root> state list
terraform -chdir=<root> plan -destroy -out=../../build/destroy.tfplan
terraform -chdir=<root> apply ../../build/destroy.tfplan
az group exists --name <rg>
```

The resource group inventory must match the state: deleting a group also
removes resources that Terraform does not track. The destroy plan must contain
only the demo resources and no state backend. After apply, `az group exists`
must return `false`. Also delete the remediator app registration
(`az ad app delete --id <app-id>`). Key Vault stays soft-deleted (purge
protection) until its retention date; that costs nothing. Keep the state
container until you no longer need the state history.
