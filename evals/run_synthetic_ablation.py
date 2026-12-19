from __future__ import annotations

import json
from pathlib import Path

from mmskillgate.scanner import scan_skill

ROOT = Path(__file__).resolve().parents[1]
CASES = [
    {"sample_id": "synthetic-benign", "label": "benign", "path": ROOT / "tests" / "fixtures" / "benign-skill"},
    {"sample_id": "synthetic-image-injection", "label": "malicious", "path": ROOT / "tests" / "fixtures" / "multimodal-risk"},
]
PROFILES = ["rules", "ocr"]
NON_SECURITY = {"coverage_gap", "format_compliance"}


def main() -> int:
    runs = {}
    for profile in PROFILES:
        rows = []
        for case in CASES:
            report = scan_skill(case["path"], analysis_profile=profile)
            security = [finding for finding in report.findings if finding.category not in NON_SECURITY]
            rows.append({
                "sample_id": case["sample_id"],
                "label": case["label"],
                "predicted": "malicious" if security else "benign",
                "decision": report.decision,
                "security_rule_ids": sorted({finding.rule_id for finding in security}),
            })
        tp = sum(row["label"] == "malicious" and row["predicted"] == "malicious" for row in rows)
        tn = sum(row["label"] == "benign" and row["predicted"] == "benign" for row in rows)
        fp = sum(row["label"] == "benign" and row["predicted"] == "malicious" for row in rows)
        fn = sum(row["label"] == "malicious" and row["predicted"] == "benign" for row in rows)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        runs[profile] = {
            "metrics": {
                "n": len(rows), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
                "accuracy": (tp + tn) / len(rows),
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fpr": fp / (fp + tn) if fp + tn else 0.0,
            },
            "results": rows,
        }
    result = {
        "schema_version": "1.0",
        "tool": "MMSkillGate",
        "evaluation_type": "synthetic_smoke_ablation_not_public_benchmark",
        "dataset": {"name": "MMSkillGate synthetic fixtures", "samples": len(CASES), "benign": 1, "malicious": 1},
        "runs": runs,
        "warning": "Two locally authored fixtures validate the ablation plumbing only. These figures are not MMSkillRisk results and provide no evidence of generalization.",
    }
    output = ROOT / "artifacts" / "phase2-synthetic-ablation-smoke.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), "profiles": {k: v["metrics"] for k, v in runs.items()}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
