"""Turn private lab exports into sanitized, offline validation evidence."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from azure_compliance_guard.evidence import make_event, read_events
from azure_compliance_guard.rules import load_default_rule_catalog

SAFE = re.compile(r"[A-Za-z0-9_.-]+\Z")
CASE = re.compile(r"ACG-VAL-[A-Z0-9-]{1,65}\Z")
SERVICES = {"storage": "storageAccounts", "key_vault": "vaults", "sql": "servers"}
VERSION_LABEL = re.compile(r"[A-Za-z0-9 ._-]{1,40}\Z")


def _identity(value: object, service: str, name: str) -> bool:
    if not isinstance(value, str):
        return False
    parts = value.lower().split("/")
    kind = SERVICES[service].lower()
    return any(
        parts[i] == kind and parts[i + 1] == name.lower() for i in range(len(parts) - 1)
    )


def _prowler_id(item: dict) -> str | None:
    metadata = item.get("metadata")
    info = item.get("finding_info")
    values = (
        metadata.get("event_code") if isinstance(metadata, dict) else None,
        info.get("check_id") if isinstance(info, dict) else None,
        item.get("check_id"),
    )
    return next((value for value in values if isinstance(value, str) and value), None)


def _prowler_resource(item: dict, service: str, name: str) -> bool:
    resources = item.get("resources")
    return isinstance(resources, list) and any(
        isinstance(resource, dict)
        and (
            resource.get("name") == name
            or _identity(resource.get("uid"), service, name)
        )
        for resource in resources
    )


def _result(
    tool: str,
    service: str,
    name: str,
    rule: str,
    mapping: dict,
    policy: list,
    prowler: list,
    findings: dict,
    completed: dict,
) -> str:
    if tool == "ACG":
        run = completed.get((service, name))
        return (
            "FAIL"
            if (service, name, rule, run) in findings
            else "PASS"
            if run
            else "ERROR"
        )
    entry = mapping[rule][tool.lower()]
    if entry["status"] == "NOT_COMPARABLE" or (
        tool == "Prowler" and not entry["check_ids"]
    ):
        return "NOT_COMPARABLE"
    if tool == "Policy":
        matches = [
            item
            for item in policy
            if isinstance(item, dict)
            and _identity(item.get("resourceId"), service, name)
            and (
                item.get("policyDefinitionName") in entry["definition_names"]
                or item.get("policyDefinitionReferenceId") in entry["definition_names"]
            )
        ]
        if not matches:
            return "ERROR"
        latest = max(matches, key=lambda item: str(item.get("timestamp", "")))
        return {"Compliant": "PASS", "NonCompliant": "FAIL"}.get(
            latest.get("complianceState"), "ERROR"
        )
    matches = [
        item
        for item in prowler
        if isinstance(item, dict)
        and _prowler_id(item) in entry["check_ids"]
        and _prowler_resource(item, service, name)
    ]
    if not matches:
        return "ERROR"
    statuses = [item.get("status_code") for item in matches]
    return (
        statuses[0]
        if statuses[0] in ("PASS", "FAIL")
        and all(status == statuses[0] for status in statuses)
        else "ERROR"
    )


def generate(
    case_id: str,
    mapping_path: Path,
    ground_truth_path: Path,
    acg_path: Path,
    policy_path: Path,
    prowler_path: Path,
    evidence_out: Path,
    markdown_out: Path,
    prowler_version: str,
    policy_source: str,
) -> None:
    if not CASE.fullmatch(case_id):
        raise ValueError("invalid case ID")
    if evidence_out == markdown_out or evidence_out.exists() or markdown_out.exists():
        raise FileExistsError("validation output already exists")
    if not VERSION_LABEL.fullmatch(prowler_version) or not VERSION_LABEL.fullmatch(
        policy_source
    ):
        raise ValueError("invalid comparator version or policy source")
    try:
        acg_version = version("nt542-cis-azure-storage")
    except PackageNotFoundError:
        acg_version = "local checkout"
    catalog = load_default_rule_catalog()
    rules = {rule.id: rule.service for rule in catalog.rules}
    mapping = json.loads(mapping_path.read_text(encoding="utf-8"))
    if set(mapping) != set(rules):
        raise ValueError("mapping rule IDs differ from packaged catalog")
    for rule_id, entry in mapping.items():
        for tool, ids in (("policy", "definition_names"), ("prowler", "check_ids")):
            candidate = entry[tool]
            if (
                candidate["status"]
                not in {"EXACT", "PARTIAL", "NOT_COMPARABLE", "UNVERIFIED"}
                or not isinstance(candidate[ids], list)
                or not all(isinstance(value, str) for value in candidate[ids])
            ):
                raise ValueError(f"invalid mapping for {rule_id}")
    truth = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    captured = datetime.fromisoformat(truth["captured_at"])
    if captured.tzinfo is None:
        raise ValueError("ground truth timestamp needs timezone")
    resources = truth["resources"]
    if not isinstance(resources, list) or not resources:
        raise ValueError("ground truth needs resources")
    for resource in resources:
        service, name = resource["service"], resource["name"]
        evaluated, failing = (
            resource["evaluated_rules"],
            resource["expected_fail_rules"],
        )
        if (
            service not in SERVICES
            or not isinstance(name, str)
            or not SAFE.fullmatch(name)
            or not isinstance(evaluated, list)
            or not evaluated
            or len(evaluated) != len(set(evaluated))
            or not set(failing) <= set(evaluated)
            or any(rules.get(rule) != service for rule in evaluated)
        ):
            raise ValueError("invalid ground truth resource or rules")
    if len({(r["service"], r["name"]) for r in resources}) != len(resources):
        raise ValueError("duplicate ground truth resource")
    acg = read_events(acg_path)
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    prowler = json.loads(prowler_path.read_text(encoding="utf-8"))
    if not isinstance(policy, list) or not isinstance(prowler, list):
        raise ValueError("comparator input must be an array")
    completed = {}
    for event in acg:
        if (
            event["event_type"] != "RUN_COMPLETED"
            or event["data"].get("status") != "COMPLETED"
        ):
            continue
        candidates = event["data"].get("resources")
        if candidates is None:
            candidates = [event["resource"]] if event["resource"] else []
        for candidate in candidates:
            key = (candidate["service"], candidate["name"])
            if key in {(r["service"], r["name"]) for r in resources}:
                current = completed.get(key)
                if current is None or event["timestamp"] > current[0]:
                    completed[key] = (event["timestamp"], event["run_id"])
    completed = {key: value[1] for key, value in completed.items()}
    findings = {
        (
            e["resource"]["service"],
            e["resource"]["name"],
            e["data"].get("rule_id"),
            e["run_id"],
        )
        for e in acg
        if e["event_type"] == "FINDING" and e["resource"]
    }
    counts = {tool: Counter() for tool in ("ACG", "Policy", "Prowler")}
    covered = {tool: set() for tool in counts}
    rows = []
    for resource in resources:
        service, name = resource["service"], resource["name"]
        for rule in resource["evaluated_rules"]:
            expected = "FAIL" if rule in resource["expected_fail_rules"] else "PASS"
            results = {
                tool: _result(
                    tool,
                    service,
                    name,
                    rule,
                    mapping,
                    policy,
                    prowler,
                    findings,
                    completed,
                )
                for tool in counts
            }
            for tool, actual in results.items():
                if actual in {"ERROR", "NOT_COMPARABLE"}:
                    counts[tool][actual] += 1
                else:
                    covered[tool].add(rule)
                    counts[tool][
                        ("TP" if actual == "FAIL" else "TN")
                        if actual == expected
                        else ("FP" if actual == "FAIL" else "FN")
                    ] += 1
            agreement = (
                "AGREE"
                if all(actual == expected for actual in results.values())
                else "DISAGREE"
                if all(actual in {"PASS", "FAIL"} for actual in results.values())
                else "INCOMPLETE"
            )
            status = f"Policy {mapping[rule]['policy']['status']}; Prowler {mapping[rule]['prowler']['status']}"
            rows.append(
                (
                    service,
                    name,
                    rule,
                    expected,
                    results["ACG"],
                    results["Policy"],
                    results["Prowler"],
                    status,
                    agreement,
                )
            )
    events = [
        make_event(
            "VALIDATION_CASE",
            run_id=case_id,
            resource=None,
            source={
                "mode": "offline",
                "collector": "live_validation",
                "catalog_version": str(catalog.schema_version),
            },
            data={
                "case_id": f"{case_id}-{tool.upper()}",
                "tp": counts[tool]["TP"],
                "tn": counts[tool]["TN"],
                "fp": counts[tool]["FP"],
                "fn": counts[tool]["FN"],
                "covered_rules": sorted(covered[tool]),
                "mapping_status": "UNVERIFIED",
                "tool": {"ACG": "acg", "Policy": "azure_policy", "Prowler": "prowler"}[
                    tool
                ],
                "tool_version": {
                    "ACG": acg_version,
                    "Policy": policy_source,
                    "Prowler": prowler_version,
                }[tool],
                "not_comparable": counts[tool]["NOT_COMPARABLE"],
                "error": counts[tool]["ERROR"],
            },
            now=captured,
        )
        for tool in counts
    ]
    heading = "| Service | Resource | Rule | Ground truth | ACG | Policy | Prowler | Mapping status | Agreement |\n|---|---|---|---|---|---|---|---|---|\n"
    table = heading + "".join("| " + " | ".join(row) + " |\n" for row in rows)
    evidence_out.parent.mkdir(parents=True, exist_ok=True)
    markdown_out.parent.mkdir(parents=True, exist_ok=True)
    with evidence_out.open("x", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps(event, separators=(",", ":")) + "\n")
    with markdown_out.open("x", encoding="utf-8") as stream:
        stream.write(table)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in (
        "case-id",
        "mapping",
        "ground-truth",
        "acg-evidence",
        "policy-states",
        "prowler",
        "evidence-out",
        "markdown-out",
        "prowler-version",
        "policy-source",
    ):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    generate(
        args.case_id,
        Path(args.mapping),
        Path(args.ground_truth),
        Path(args.acg_evidence),
        Path(args.policy_states),
        Path(args.prowler),
        Path(args.evidence_out),
        Path(args.markdown_out),
        args.prowler_version,
        args.policy_source,
    )


if __name__ == "__main__":
    main()
