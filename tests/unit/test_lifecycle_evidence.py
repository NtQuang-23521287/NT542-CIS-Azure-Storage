import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from azure_compliance_guard import cli
from azure_compliance_guard.collectors import FixtureKeyVaultCollector
from azure_compliance_guard.evidence import make_event, read_events
from azure_compliance_guard.exceptions import ExceptionRepository
from azure_compliance_guard.models import ResourceRef
from azure_compliance_guard.remediation import approve_plan, create_plan
from azure_compliance_guard.report import build_report_context, render_report
from azure_compliance_guard.rules import load_default_rule_catalog
from azure_compliance_guard.scan import evaluate_states


def test_plan_approve_dry_run_and_refusal_evidence(tmp_path, capsys):
    evidence = tmp_path / "events.jsonl"
    plan_path = tmp_path / "plan.json"
    approval_path = tmp_path / "approval.json"
    assert (
        cli.main(
            [
                "remediation",
                "plan",
                "--source",
                "fixture",
                "--finding",
                "ACG-STO-001",
                "--output",
                str(plan_path),
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    plan = json.loads(plan_path.read_text())
    assert (
        cli.main(
            [
                "remediation",
                "approve",
                "--plan",
                str(plan_path),
                "--approver",
                "operator",
                "--confirm-hash",
                plan["plan_hash"],
                "--output",
                str(approval_path),
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "remediation",
                "apply",
                "--plan",
                str(plan_path),
                "--dry-run",
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "remediation",
                "apply",
                "--plan",
                str(plan_path),
                "--execute",
                "--evidence",
                str(evidence),
            ]
        )
        == 3
    )
    events = read_events(evidence)
    assert [item["event_type"] for item in events] == [
        "REMEDIATION_PLANNED",
        "REMEDIATION_APPROVED",
        "REMEDIATION_DRY_RUN",
        "REMEDIATION_FAILED",
    ]
    assert [item["data"]["status"] for item in events] == [
        "PLANNED",
        "APPROVED",
        "DRY_RUN",
        "CONFIGURATION_ERROR",
    ]
    assert all(
        item["resource"] == plan["resource"]
        and item["data"]["plan_id"] == plan["plan_id"]
        for item in events
    )
    assert "operator" not in evidence.read_text()
    assert "DRY_RUN" in capsys.readouterr().out


@pytest.mark.parametrize(
    "status,expected",
    [
        ("VERIFIED", "REMEDIATION_VERIFIED"),
        ("STALE", "REMEDIATION_FAILED"),
        ("REJECTED", "REMEDIATION_FAILED"),
        ("EXECUTION_FAILED", "REMEDIATION_FAILED"),
        ("VERIFICATION_FAILED", "REMEDIATION_FAILED"),
    ],
)
def test_execute_terminal_events(tmp_path, monkeypatch, status, expected):
    subscription = "00000000-0000-0000-0000-000000000001"
    state = FixtureKeyVaultCollector(
        "src/azure_compliance_guard/fixtures/key_vault_drift.json"
    ).collect()[0]
    state = replace(
        state, resource=replace(state.resource, subscription_id=subscription)
    )
    catalog = load_default_rule_catalog()
    finding = next(
        item
        for item in evaluate_states([state], catalog)
        if item.rule_id == "ACG-KV-001"
    )
    rule = next(item for item in catalog.rules if item.id == finding.rule_id)
    plan = create_plan(finding, state, rule, source="azure")
    approval = approve_plan(plan, "operator")
    plan_path = tmp_path / "plan.json"
    approval_path = tmp_path / "approval.json"
    db_path = tmp_path / "exceptions.sqlite3"
    evidence = tmp_path / "events.jsonl"
    plan_path.write_text(json.dumps(plan.to_dict()))
    approval_path.write_text(json.dumps(approval.to_dict()))
    ExceptionRepository(db_path).initialize()
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", subscription)
    monkeypatch.setenv("ALLOW_AZURE_MUTATIONS", "true")
    monkeypatch.setattr(cli, "AzureCliJsonRunner", lambda _subscription: object())
    monkeypatch.setattr(
        cli,
        "AzureExecutor",
        lambda **_kwargs: type("Executor", (), {"execute": lambda self, _plan: True})(),
    )
    monkeypatch.setattr(
        cli,
        "apply_plan",
        lambda *_args, **_kwargs: type(
            "Result", (), {"status": status, "to_dict": lambda self: {"status": status}}
        )(),
    )
    code = cli.main(
        [
            "remediation",
            "apply",
            "--plan",
            str(plan_path),
            "--approval",
            str(approval_path),
            "--exceptions-db",
            str(db_path),
            "--execute",
            "--evidence",
            str(evidence),
        ]
    )
    assert code == (0 if status == "VERIFIED" else 2)
    events = read_events(evidence)
    assert [item["event_type"] for item in events] == [
        "REMEDIATION_EXECUTION",
        expected,
    ]
    assert events[-1]["data"]["status"] == status
    if status == "VERIFIED":
        assert events[-1]["data"]["verification_ms"] >= 0


def test_exception_events_and_no_free_text(tmp_path, capsys, monkeypatch):
    db = tmp_path / "exceptions.sqlite3"
    evidence = tmp_path / "events.jsonl"
    assert cli.main(["exception", "init", "--db", str(db)]) == 0

    def request():
        assert (
            cli.main(
                [
                    "exception",
                    "request",
                    "--db",
                    str(db),
                    "--resource-id",
                    "/subscriptions/demo/resourcegroups/lab/providers/microsoft.storage/storageaccounts/demo",
                    "--resource-name",
                    "demo",
                    "--rule-id",
                    "ACG-STO-001",
                    "--owner",
                    "owner",
                    "--reason",
                    "private reason",
                    "--ticket",
                    "secret-ticket",
                    "--minutes",
                    "1",
                    "--evidence",
                    str(evidence),
                ]
            )
            == 0
        )
        return json.loads(capsys.readouterr().out)["id"]

    capsys.readouterr()
    first = request()
    assert (
        cli.main(
            [
                "exception",
                "activate",
                "--db",
                str(db),
                "--id",
                first,
                "--approved-by",
                "reviewer",
                "--expected-version",
                "1",
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "exception",
                "revoke",
                "--db",
                str(db),
                "--id",
                first,
                "--actor",
                "operator",
                "--reason",
                "private closure",
                "--expected-version",
                "2",
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    capsys.readouterr()
    second = request()
    assert (
        cli.main(
            [
                "exception",
                "activate",
                "--db",
                str(db),
                "--id",
                second,
                "--approved-by",
                "reviewer",
                "--expected-version",
                "1",
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    capsys.readouterr()
    from azure_compliance_guard import exceptions as exception_module

    class Future(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(minutes=2)

    monkeypatch.setattr(exception_module, "datetime", Future)
    assert (
        cli.main(
            [
                "exception",
                "expire",
                "--db",
                str(db),
                "--id",
                second,
                "--expected-version",
                "2",
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    events = read_events(evidence)
    assert [item["event_type"] for item in events] == [
        "EXCEPTION_CREATED",
        "EXCEPTION_ACTIVATED",
        "EXCEPTION_REVOKED",
        "EXCEPTION_CREATED",
        "EXCEPTION_ACTIVATED",
        "EXCEPTION_EXPIRED",
    ]
    assert all(
        item["resource"]["name"] == "demo" and item["data"]["rule_id"] == "ACG-STO-001"
        for item in events
    )
    assert (
        "private reason" not in evidence.read_text()
        and "private closure" not in evidence.read_text()
        and "secret-ticket" not in evidence.read_text()
    )


def test_report_dedupes_and_resolves_after_clean_scan_or_verification():
    base = datetime(2026, 1, 1, tzinfo=UTC)
    resource = {"service": "storage", "name": "demo", "resource_group": "lab"}
    source = {"mode": "fixture", "collector": "storage"}

    def event(kind, minute, data, *, run="one", ref=resource):
        return make_event(
            kind,
            run_id=run,
            resource=ref,
            source=source,
            data=data,
            now=base + timedelta(minutes=minute),
        )

    findings = [
        event("FINDING", 0, {"rule_id": "ACG-STO-001", "severity": "WARNING"}),
        event(
            "FINDING", 1, {"rule_id": "ACG-STO-001", "severity": "CRITICAL"}, run="two"
        ),
        event(
            "FINDING", 1, {"rule_id": "ACG-STO-002", "severity": "WARNING"}, run="two"
        ),
    ]
    context = build_report_context(
        findings
        + [
            event(
                "RUN_COMPLETED",
                2,
                {"status": "COMPLETED", "rules_evaluated": 2},
                run="three",
                ref=None,
            ),
            event(
                "FINDING",
                3,
                {"rule_id": "ACG-STO-003", "severity": "WARNING"},
                run="four",
            ),
            event(
                "REMEDIATION_VERIFIED",
                4,
                {"rule_id": "ACG-STO-003", "verification_ms": 4},
            ),
        ]
    )
    assert len(context["findings"]) == 3
    assert all(item["data"]["status"] == "RESOLVED" for item in context["findings"])
    assert (
        context["summary"]["warning"]
        == context["summary"]["critical"]
        == context["summary"]["findings"]
        == 0
    )
    assert 'value="RESOLVED"' in render_report(findings)


@pytest.mark.parametrize(
    ("scanned", "legacy", "expected"),
    [
        ("other", False, "FAIL"),
        ("affected", False, "RESOLVED"),
        ("affected", True, "RESOLVED"),
        ("other", True, "FAIL"),
    ],
)
def test_clean_scan_requires_scanned_resource(scanned, legacy, expected):
    base = datetime(2026, 1, 1, tzinfo=UTC)
    affected = {
        "service": "storage",
        "name": "affected",
        "resource_group": "lab",
        "subscription_id": "subscription-private",
    }
    other = {**affected, "name": "other"}
    source = {"mode": "fixture", "collector": "storage"}
    events = [
        make_event(
            "FINDING",
            run_id="first",
            resource=affected,
            source=source,
            data={"rule_id": "ACG-STO-001", "severity": "WARNING"},
            now=base,
        )
    ]
    if scanned == "other":
        events.append(
            make_event(
                "FINDING",
                run_id="first",
                resource=other,
                source=source,
                data={"rule_id": "ACG-STO-002", "severity": "WARNING"},
                now=base,
            )
        )
    events.append(
        make_event(
            "RUN_COMPLETED",
            run_id="second",
            resource=None,
            source=source,
            data={
                "status": "COMPLETED",
                **(
                    {}
                    if legacy
                    else {"resources": [affected if scanned == "affected" else other]}
                ),
            },
            now=base + timedelta(minutes=1),
        )
    )
    context = build_report_context(events)
    row = next(
        item for item in context["findings"] if item["data"]["rule_id"] == "ACG-STO-001"
    )
    assert row["data"]["status"] == expected


@pytest.mark.parametrize("command", ["scan", "watch"])
def test_scan_evidence_lists_resources_without_report_leak(
    command, tmp_path, monkeypatch
):
    resource = ResourceRef("storage", "private-group", "private-account", "private-id")
    monkeypatch.setattr(
        cli, "_collect_scan", lambda args: ([SimpleNamespace(resource=resource)], [])
    )
    evidence = tmp_path / "evidence.jsonl"
    arguments = [command, "--source", "fixture", "--output", str(evidence)]
    if command == "watch":
        arguments += ["--iterations", "1"]
    assert cli.main(arguments) == 0
    events = read_events(evidence)
    completed = next(item for item in events if item["event_type"] == "RUN_COMPLETED")
    assert completed["schema_version"] == 1
    assert completed["data"]["resources"] == [resource.to_dict()]
    html = render_report(events)
    for raw in ("private-group", "private-account", "private-id"):
        assert raw not in html
