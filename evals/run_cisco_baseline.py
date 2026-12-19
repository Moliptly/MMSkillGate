from __future__ import annotations

import argparse
import json
from pathlib import Path

from mmskillgate.benchmark import run_cisco_skill_scanner_baseline


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a version-pinned Cisco Skill Scanner baseline on MMSkillRisk packages.")
    parser.add_argument("--repo-root", required=True, help="Local MMSkillRisk repository clone")
    parser.add_argument("--expected-version", required=True, help="Exact skill-scanner version, e.g. 2.3.3 or 2.0.14")
    parser.add_argument("--policy", help="Optional policy preset; omit to use the scanner default")
    parser.add_argument("--use-llm", action="store_true", help="Enable the Cisco scanner's LLM judge; may transmit Skill content to its configured provider")
    parser.add_argument("--limit-per-class", type=int, help="Optional pilot limit for each class")
    parser.add_argument("--output-dir", required=True, help="Directory for raw per-sample scanner JSON")
    parser.add_argument("--output", required=True, help="Normalized metrics JSON output")
    args = parser.parse_args()

    if Path(args.output).exists():
        parser.error("output summary already exists; choose a new experiment destination")

    report = run_cisco_skill_scanner_baseline(
        args.repo_root,
        expected_version=args.expected_version,
        use_llm=args.use_llm,
        policy=args.policy,
        limit_per_class=args.limit_per_class,
        output_dir=args.output_dir,
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"output": str(output), "scanner_version": report["scanner_version"], "metrics": report["metrics"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
