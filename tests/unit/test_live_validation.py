import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from azure_compliance_guard.evidence import make_event, read_events
from scripts.live_validation import generate

NOW = datetime(2026, 10, 24, tzinfo=UTC)
RESOURCE = {
    "service": "storage",
    "name": "labstorage",
    "resource_group": "rg-private",
    "subscription_id": "secret-subscription",
}
BASE = Path(__file__).resolve().parents[2] / "scripts" / "validation_mapping.json"


def _json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _event(kind, run, data):
    return make_event(
        kind,
        run_id=run,
        resource=RESOURCE if kind == "FINDING" else None,
        source={"mode": "azure", "collector": "storage"},
        data=data,
        now=NOW,
    )


def test_comparison_counts_and_sanitization(tmp_path):
    mapping = json.loads(BASE.read_text(encoding="utf-8"))
    for number in (1, 2, 3, 4):
        entry = mapping[f"ACG-STO-{number:03}"]
        entry["prowler"] = {"check_ids": [f"check-{number}"], "status": "PARTIAL"}
        entry["policy"] = {
            "definition_names": [f"policy-{number}"],
            "status": "PARTIAL",
        }
    mapping["ACG-STO-004"]["policy"] = {
        "definition_names": [],
        "status": "NOT_COMPARABLE",
    }
    _json(tmp_path / "mapping.json", mapping)
    _json(
        tmp_path / "truth.json",
        {
            "captured_at": NOW.isoformat(),
            "resources": [
                {
                    "service": "storage",
                    "name": "labstorage",
                    "expected_fail_rules": ["ACG-STO-001", "ACG-STO-004"],
                    "evaluated_rules": [f"ACG-STO-{n:03}" for n in (1, 2, 3, 4)],
                }
            ],
        },
    )
    events = [
        _event("FINDING", "old", {"rule_id": "ACG-STO-002"}),
        _event("FINDING", "latest", {"rule_id": "ACG-STO-001"}),
        _event("FINDING", "latest", {"rule_id": "ACG-STO-003"}),
        _event(
            "RUN_COMPLETED", "latest", {"status": "COMPLETED", "resources": [RESOURCE]}
        ),
    ]
    (tmp_path / "acg.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in events), encoding="utf-8"
    )
    policy = [
        {
            "resourceId": "/subscriptions/secret-subscription/resourceGroups/secret-rg/providers/Microsoft.Storage/storageAccounts/labstorage",
            "policyDefinitionName": f"policy-{n}",
            "complianceState": state,
            "timestamp": NOW.isoformat(),
        }
        for n, state in ((1, "NonCompliant"), (2, "Compliant"), (3, "NonCompliant"))
    ]
    _json(tmp_path / "policy.json", policy)
    prowler = [
        {
            "status_code": status,
            "metadata": {"event_code": f"check-{n}"},
            "resources": [
                {
                    "uid": "/subscriptions/secret-subscription/providers/Microsoft.Storage/storageAccounts/labstorage"
                }
            ],
        }
        for n, status in ((1, "FAIL"), (2, "PASS"), (3, "FAIL"))
    ]
    prowler.append(
        {
            "status_code": "PASS",
            "metadata": {"event_code": "check-4"},
            "resources": "unknown",
        }
    )
    _json(tmp_path / "prowler.json", prowler)
    output = tmp_path / "validation.jsonl"
    table = tmp_path / "table.md"
    args = (
        "ACG-VAL-LIVE-SECURE",
        tmp_path / "mapping.json",
        tmp_path / "truth.json",
        tmp_path / "acg.jsonl",
        tmp_path / "policy.json",
        tmp_path / "prowler.json",
        output,
        table,
        "5.45.0",
        "ASC Default initiative",
    )
    generate(*args)
    records = {
        e["data"]["case_id"].split("-")[-1]: e["data"] for e in read_events(output)
    }
    assert (
        records["ACG"]["tp"],
        records["ACG"]["tn"],
        records["ACG"]["fp"],
        records["ACG"]["fn"],
    ) == (1, 1, 1, 1)
    assert (
        records["POLICY"]["tp"],
        records["POLICY"]["tn"],
        records["POLICY"]["fp"],
        records["POLICY"]["not_comparable"],
    ) == (1, 1, 1, 1)
    assert records["PROWLER"]["error"] == 1
    assert {record["tool"] for record in records.values()} == {
        "acg",
        "azure_policy",
        "prowler",
    }
    assert records["POLICY"]["tool_version"] == "ASC Default initiative"
    assert records["PROWLER"]["tool_version"] == "5.45.0"
    assert records["ACG"]["tool_version"]
    assert "ERROR" in table.read_text(encoding="utf-8")
    assert "/subscriptions/" not in output.read_text(
        encoding="utf-8"
    ) + table.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        generate(*args)
