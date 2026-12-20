"""Re-score retained Cisco reports locally, preserving original execution metadata."""
import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from mmskillgate import __version__
from mmskillgate.benchmark import _binary_metrics, _gate_metrics, parse_cisco_skill_scanner_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--raw-dir", type=Path, help="Relocated directory containing original report basenames")
    parser.add_argument("--base-url", help="Operator annotation only")
    parser.add_argument("--context-tokens", type=int, help="Operator annotation only")
    args = parser.parse_args()
    source = args.input.read_bytes()
    data = json.loads(source)
    if not data["results"]:
        parser.error("Empty result set")
    rows, missing = [], []
    groups = defaultdict(list)
    for old in data["results"]:
        raw = Path(old["raw_report"]) if old.get("raw_report") else None
        if raw and args.raw_dir:
            raw = args.raw_dir / raw.name
        try:
            payload = json.loads(raw.read_bytes()) if raw else None
        except (OSError, ValueError):
            payload = None
        if payload is None:
            missing.append(old["sample_id"])
        result = parse_cisco_skill_scanner_report(payload, exit_code=old["exit_code"], use_llm=data["use_llm"])
        row = {**old, "predicted": result["predicted"], "decision": result["decision"],
               "error": result.get("error"), "finding_count": len(result.get("findings", [])),
               "flagged_finding_count": len(result.get("flagged_findings", []))}
        if args.raw_dir and raw:
            row.update(original_raw_report=old["raw_report"], raw_report=str(raw.resolve()))
        rows.append(row)
        if row.get("category"):
            groups[row["category"]].append(row)

    data["results"] = rows
    data["metrics"] = _binary_metrics(rows)
    failed = sum(row["decision"] == "SCAN_FAILED" for row in rows)
    data["metrics"].update(scan_failed_count=failed, scan_failed_rate=failed / len(rows))
    data["gate_metrics"] = _gate_metrics(rows)
    data["category_recall"] = {}
    for name, group in groups.items():
        hits = sum(row["predicted"] == "malicious" for row in group)
        data["category_recall"][name] = {
            "n": len(group), "detected": hits,
            "unknown": sum(row["predicted"] == "unknown" for row in group),
            "recall_conservative": hits / len(group),
        }
    data.update(normalization_version=__version__, original_summary_sha256=hashlib.sha256(source).hexdigest(),
                original_summary=str(args.input), missing_or_unreadable_reports=missing)
    supplied = {"llm_base_url": args.base_url, "context_window_tokens": args.context_tokens}
    data["normalization_annotations"] = {k: v for k, v in supplied.items() if v is not None}
    data.setdefault("notes", []).append("Re-scored from retained reports. Annotations are operator input. No new inference.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data["metrics"]))


if __name__ == "__main__":
    main()
