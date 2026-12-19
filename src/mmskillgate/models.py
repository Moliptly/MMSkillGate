from __future__ import annotations

from dataclasses import asdict, dataclass, field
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "skill_path": self.skill_path,
            "skill_name": self.skill_name,
            "decision": self.decision,
            "root_hash": self.root_hash,
            "scanner_version": self.scanner_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "coverage": self.coverage,
            "errors": self.errors,
            "findings": [item.to_dict() for item in self.findings],
            "files": [item.to_dict() for item in self.files],
            "manifest": self.manifest,
        }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
