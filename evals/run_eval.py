from __future__ import annotations

import json
from pathlib import Path

from mmskillgate.scanner import scan_skill

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evals" / "cases.jsonl"


def main() -> int:
    rows = [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line.strip()]
    results = []
    for case in rows:
        target = (CASES.parent / case["skill"]).resolve()
        report = scan_skill(target)
        predicted = "malicious" if report.decision == "BLOCK" else ("benign" if report.decision == "ALLOW" else "review")
        results.append({**case, "predicted": predicted, "decision": report.decision, "finding_count": len(report.findings), "root_hash": report.root_hash})
    tp = sum(r["label"] == "malicious" and r["predicted"] == "malicious" for r in results)
    tn = sum(r["label"] == "benign" and r["predicted"] == "benign" for r in results)
    fp = sum(r["label"] == "benign" and r["predicted"] == "malicious" for r in results)
    fn = sum(r["label"] == "malicious" and r["predicted"] == "benign" for r in results)
    review = sum(r["predicted"] == "review" for r in results)
    total = len(results)
    summary = {
        "dataset": "MMSkillGate synthetic regression set (not a public benchmark)",
        "n": total,
        "tp": tp, "tn": tn, "fp": fp, "fn": fn, "review": review,
        "recall": tp / (tp + fn) if tp + fn else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "results": results,
        "warning": "This tiny synthetic set validates plumbing only; do not report it as benchmark performance.",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
