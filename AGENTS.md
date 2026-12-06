# Repository Guidelines

## Project Structure & Module Organization

`src/azure_compliance_guard/` contains the installable `acg` CLI, collectors, rules, fixtures, and report template. `Compliance/engine/` holds the legacy monitor and remediation code during migration. `Terraform/azure-minimal-storage/` is the small demo root; `Terraform/azure-secure-storage/` is the full lab root. Keep offline tests in `tests/unit/` or `tests/integration/`, Azure-backed tests in `tests/live/`, reusable data in `tests/fixtures/`, and architecture or validation notes in `docs/`.

## Build, Test, and Development Commands

Use Python 3.14 from the repository root. Install pinned development dependencies with `python -m pip install --require-hashes -r requirements-dev.lock`, then install the CLI with `python -m pip install -e .`. Run `acg --help` to inspect commands or `acg scan --source fixture` for a local scan. Run `ruff check .` and `ruff format --check .` before submitting changes. Run `python -m pytest -m "not live" -q --cov=evaluator --cov=remediation --cov=incident_response --cov=azure_cli --cov-fail-under=80` for the CI test gate. In **each** Terraform root, run `terraform fmt -check -recursive`, `terraform init -backend=false -input=false -lockfile=readonly`, and `terraform validate -no-color`.

## Coding Style & Naming Conventions

Use four-space Python indentation, snake_case modules/functions, and `test_*.py` test files. Follow Ruff's configured lint rules and formatter; format changed files with `ruff format path/to/file.py`. Keep Terraform resources split by concern, as in `storage.tf` and `network.tf`. When dependencies change, update `pyproject.toml` and regenerate both hash-locked requirements files.

## Testing Guidelines

Use pytest fixtures and mocks for normal tests; offline runs must not require Azure credentials or create resources. Mark cross-module offline tests with `@pytest.mark.integration` and Azure-backed tests with `@pytest.mark.live`. The default pytest configuration excludes live tests. CI requires at least 80% combined coverage across the four legacy decision modules named in the test command above.

## Commit & Pull Request Guidelines

Recent commits use prefixes such as `feat:`, `fix:`, and `docs:` followed by a short imperative summary. Open a focused PR against `main` describing the problem, intended behavior, and offline evidence; link a relevant issue when one exists. Include screenshots or sample output for report or CLI presentation changes. Keep credentials, Terraform state, plan files, and private evidence out of commits. Do not run Terraform `apply` or `destroy` as part of PR checks; Azure plans use the separate manual workflow.
