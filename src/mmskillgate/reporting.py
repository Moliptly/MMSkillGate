from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .models import Finding, ScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def report_to_sarif(report: ScanReport) -> dict[str, Any]:
    severity_to_level = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }
    unique_rules: dict[str, Finding] = {}
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        unique_rules.setdefault(finding.rule_id, finding)
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": severity_to_level.get(finding.severity, "warning"),
            "message": {"text": finding.message},
            "properties": {
                "severity": finding.severity,
                "category": finding.category,
                "modality": finding.modality,
                "confidence": finding.confidence,
                "evidence": finding.evidence,
                "recommendation": finding.recommendation,
                **finding.metadata,
            },
        }
        if finding.file_path:
            physical: dict[str, Any] = {"artifactLocation": {"uri": quote(finding.file_path.replace("\\", "/"), safe="/.-_")}}
            if finding.line_number:
                physical["region"] = {"startLine": finding.line_number}
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)

    rules = []
    for rule_id, finding in sorted(unique_rules.items()):
        rules.append({
            "id": rule_id,
            "shortDescription": {"text": finding.category.replace("_", " ").title()},
            "fullDescription": {"text": finding.message},
            "help": {"text": finding.recommendation or "Review this finding and determine an appropriate remediation."},
            "properties": {"defaultSeverity": finding.severity},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "MMSkillGate", "version": report.scanner_version, "rules": rules}},
            "invocations": [{
                "executionSuccessful": report.decision != "SCAN_FAILED",
                "properties": {"decision": report.decision, "rootHash": report.root_hash, "coverage": report.coverage},
            }],
            "results": results,
            "properties": {"skillName": report.skill_name, "rootHash": report.root_hash, "decision": report.decision},
        }],
    }
