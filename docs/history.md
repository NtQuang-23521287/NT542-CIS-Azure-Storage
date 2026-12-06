# Project history

The project grew in phases. Each phase has a status page with its exact scope,
commands and limits. This page summarizes them and keeps notes that used to be
in the README.

| Phase | What it added | Details |
|---|---|---|
| A–C | Audit of the original lab, safety baseline, offline tests with mocks | [baseline](baseline.md), [deep review](PROJECT_DEEP_REVIEW.md) |
| D | Offline CI: Ruff, pytest with 80% coverage on four legacy modules, Terraform validate, Trivy | `.github/workflows/ci.yml` |
| E | Installable `acg` CLI, typed models, schema-v1 YAML rules for Storage, Key Vault and SQL | [Phase E](phase-e-status.md) |
| F | Remediation plan, exact-hash approval, gated execution and verification | [Phase F](phase-f-status.md) |
| G | SQLite exception store with versions and a hash chain | [Phase G](phase-g-status.md) |
| H | JSONL evidence and redacted HTML report | [Phase H](phase-h-status.md) |
| I | Storage incident detection from `StorageBlobLogs` | [Phase I](phase-i-status.md) |
| J | Manual OIDC Azure plan workflow, release workflow with SBOM and provenance | [Phase J](phase-j-status.md), [operations](phase-j-operations.md) |
| K | Cost-safe minimal root, live demo on Azure, comparison with Azure Policy and Prowler | [Phase K](phase-k-status.md), [live run](phase-k-live-run.md) |

## Legacy monitor

`Compliance/engine/` is the original monitor. It reads Storage through a
service principal and Key Vault/SQL through the logged-in Azure CLI, scoped by
`AZURE_SUBSCRIPTION_ID`. It only suggests remediation and never changes Azure,
even with `ALLOW_AZURE_MUTATIONS=true`. Run it only in a lab, with the least
RBAC each step needs:

```powershell
Set-Location Compliance\engine
python -m pip install -r requirements.txt
python main.py
```

Main variables: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
`AZURE_SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `STORAGE_ACCOUNT_NAME`,
`KEY_VAULT_NAME`, `SQL_SERVER_NAME`. The new package does not import the legacy
decision modules (see [ADR 0001](decisions/0001-incremental-cli-package.md)).

## Dependencies and repository settings

`pyproject.toml` declares direct dependencies. `requirements.lock` (runtime) and
`requirements-dev.lock` (runtime plus test and lint tools) pin versions and
SHA-256 hashes for Python 3.14. Regenerate both after any dependency change:

```powershell
uv pip compile pyproject.toml --generate-hashes --python-version 3.14 --output-file requirements.lock
uv pip compile pyproject.toml --extra dev --generate-hashes --python-version 3.14 --output-file requirements-dev.lock
```

Dependabot watches Python and GitHub Actions. Do not merge a manifest change
without updated lock files. Actions are pinned by commit SHA and the CI token
has `contents: read` only. The repository owner should enable CodeQL default
setup, secret scanning, push protection and branch rules on `main` in GitHub
settings; workflow files cannot turn these on.
