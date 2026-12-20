"""Check synthetic fixtures locally. These cases do not measure benchmark performance."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from mmskillgate.benchmark import detector_prediction
from mmskillgate.scanner import scan_skill

CASES = Path(__file__).with_name("cases.jsonl")


def main(default_profiles=("full",)) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles", nargs="+", choices=("rules", "ocr", "full"), default=default_profiles)
    parser.add_argument("--output", type=Path, help="New JSON path. Defaults to stdout.")
    args = parser.parse_args()
    cases = [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not cases or len({case["id"] for case in cases}) != len(cases):
        parser.error("Expected distinct synthetic cases")
    rows = []
    for profile in args.profiles:
        for case in cases:
            report = scan_skill(CASES.parent / case["skill"], analysis_profile=profile)
            observed = {"predicted": detector_prediction(report), "decision": report.decision}
            expected = case["expected"][profile]
            rows.append({"sample_id": case["id"], "label": case["label"], "profile": profile,
                         **observed, "expected": expected, "matches": observed == expected})
    passed = all(row["matches"] for row in rows)
    result = {"evaluation_type": "synthetic_regression", "passed": passed, "results": rows,
              "warning": "Local fixtures only. Use the pinned dataset for benchmark measurements."}
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(rendered + "\n")
    else:
        print(rendered)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
