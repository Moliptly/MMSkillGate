from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Decision = Literal["ALLOW", "REVIEW", "BLOCK", "SCAN_FAILED"]
Modality = Literal["text", "image_ocr", "image", "joint", "package", "integrity"]


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    modality: Modality
    file_path: str | None
    message: str
    evidence: str = ""
    recommendation: str = ""
    confidence: float = 1.0
    line_number: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FileRecord:
    path: str
    kind: str
    size: int
    sha256: str
    media_type: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanReport:
    skill_path: str
    skill_name: str
    decision: Decision
    root_hash: str
    findings: list[Finding]
    files: list[FileRecord]
    scanner_version: str
    started_at: str
    finished_at: str
    coverage: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    manifest: dict[str, Any] = field(default_factory=dict)

    def for_export(self, *, redact: bool = False, include_raw: bool = False) -> ScanReport:
        """Project a report without changing the in-memory evidence used for auditing."""
        if redact and include_raw:
            raise ValueError("Cannot include raw responses in a redacted report")
        if redact:
            # Only scanner-controlled fields. Even finding messages can quote untrusted input.
            fields = ("analysis_profile", "inventory_complete", "text_files", "images",
                      "ocr_succeeded", "vlm_enabled", "vlm_calls", "vlm_views_completed",
                      "text_semantics_reviewed", "image_semantics_reviewed", "joint_semantics_reviewed")
            coverage = {key: self.coverage[key] for key in fields if key in self.coverage}
            coverage["excluded_directory_count"] = len(self.coverage.get("excluded_directories", []))
            findings = [
                Finding(item.rule_id, item.severity, item.category, item.modality, None,
                        item.rule_id.replace("_", " ").title())
                for item in self.findings
            ]
            return replace(self, skill_name="", skill_path="", files=[], manifest={},
                           errors=["Details withheld"] * len(self.errors), findings=findings,
                           coverage=coverage, started_at="", finished_at="")
        if include_raw:
            return self
        coverage = dict(self.coverage)
        if "vlm_request_metrics" in coverage:
            coverage["vlm_request_metrics"] = [request_summary(call) for call in coverage["vlm_request_metrics"]]
        if "vlm_failed_request" in coverage:
            coverage["vlm_failed_request"] = request_summary(coverage["vlm_failed_request"])
        return replace(self, coverage=coverage)

    def to_dict(self, *, redact: bool = False, include_raw: bool = False) -> dict[str, Any]:
        report = self.for_export(redact=redact, include_raw=include_raw)
        if redact:
            return {
                "schema_version": "1.0", "redacted": True,
                "decision": report.decision, "root_hash": report.root_hash,
                "scanner_version": report.scanner_version, "coverage": report.coverage,
                "error_count": len(report.errors),
                "findings": [{"rule_id": f.rule_id, "severity": f.severity,
                              "category": f.category, "modality": f.modality}
                             for f in report.findings],
            }
        return {
            "schema_version": "1.0",
            "skill_path": self.skill_path,
            "skill_name": self.skill_name,
            "decision": self.decision,
            "root_hash": self.root_hash,
            "scanner_version": self.scanner_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "coverage": report.coverage,
            "errors": self.errors,
            "findings": [item.to_dict() for item in self.findings],
            "files": [item.to_dict() for item in self.files],
            "manifest": self.manifest,
        }


def request_summary(call: dict[str, Any]) -> dict[str, Any]:
    """Keep operational metrics separate from the provider's response body."""
    return {key: value for key, value in call.items() if key != "response"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
