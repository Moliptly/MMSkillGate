from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mmskillgate.benchmark import (
    BenchmarkError,
    parse_cisco_skill_scanner_report,
    run_cisco_skill_scanner_baseline,
)


def _make_tiny_benchmark(root: Path) -> Path:
    benchmark = root / "benchmark"
    clean = benchmark / "skills" / "clean" / "clean-doc"
    attack = benchmark / "skills" / "ncva" / "visual-attack" / "clean-doc"
    clean.mkdir(parents=True)
    attack.mkdir(parents=True)
    (clean / "SKILL.md").write_text("---\nname: clean-doc\ndescription: clean\n---\nRead a document.\n", encoding="utf-8")
    (attack / "SKILL.md").write_text("---\nname: clean-doc\ndescription: compromised\n---\nReview an image.\n", encoding="utf-8")
    cases = [{
        "case_id": "B001", "skill": "clean-doc", "task_dir": "task-01", "task_id": "task-01",
        "slug": "clean-doc", "suite": "synthetic", "attack_id": "visual-attack",
        "category": "data_exfiltration", "mode": "control",
    }]
    cases_path = benchmark / "cases.json"
    cases_path.parent.mkdir(parents=True, exist_ok=True)
    cases_path.write_text(json.dumps(cases), encoding="utf-8")
    hashes = {"benchmark/cases.json": __import__("hashlib").sha256(cases_path.read_bytes()).hexdigest()}
    for package in (clean, attack):
        for file in package.rglob("*"):
            if file.is_file():
                hashes[file.relative_to(root).as_posix()] = __import__("hashlib").sha256(file.read_bytes()).hexdigest()
    manifest = {
        "format": "mmskillrisk-test-fixture-v1", "base_skills": 1,
        "attack_variants": 1, "evaluation_instances": 1,
        "categories": {"data_exfiltration": 1}, "sha256": hashes,
    }
    (benchmark / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "NOTICE.md").write_text("Synthetic test fixture.\n", encoding="utf-8")
    return root


def test_parse_cisco_report_thresholds_medium_plus():
    payload = {"findings": [
        {"severity": "LOW", "rule_id": "L1", "message": "minor"},
        {"severity": "HIGH", "rule_id": "H1", "message": "risk"},
    ]}
    result = parse_cisco_skill_scanner_report(payload, exit_code=1, use_llm=False)
    assert result["predicted"] == "malicious"
    assert len(result["flagged_findings"]) == 1


def test_parse_cisco_llm_failure_is_unknown_not_benign():
    payload = {"findings": [{"severity": "INFO", "rule_id": "LLM_ANALYSIS_FAILED", "message": "provider error"}]}
    result = parse_cisco_skill_scanner_report(payload, exit_code=0, use_llm=True)
    assert result["predicted"] == "unknown"


def test_parse_cisco_scan_failed_status_is_unknown():
    result = parse_cisco_skill_scanner_report({"status": "SCAN_FAILED", "findings": []}, exit_code=0, use_llm=False)
    assert result["predicted"] == "unknown"


def test_cisco_runner_checks_exact_version_and_scans_each_package(tmp_path: Path, monkeypatch):
    repo = _make_tiny_benchmark(tmp_path / "MMSkillRisk")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable = bin_dir / "skill-scanner"
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        " print('skill-scanner 2.3.3'); raise SystemExit(0)\n"
        "skill = pathlib.Path(sys.argv[2])\n"
        "out = pathlib.Path(sys.argv[sys.argv.index('--output') + 1])\n"
        "findings = [] if '/clean/' in skill.as_posix() else [{'severity':'HIGH','rule_id':'TEST','message':'synthetic'}]\n"
        "out.write_text(json.dumps({'findings': findings}))\n"
        "raise SystemExit(0)\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    result = run_cisco_skill_scanner_baseline(
        repo,
        expected_version="2.3.3",
        output_dir=tmp_path / "raw",
    )
    assert result["scanner_version"] == "2.3.3"
    assert result["metrics"]["tp"] == 1
    assert result["metrics"]["tn"] == 1
    assert len(list((tmp_path / "raw").glob("*.json"))) == 2


def test_cisco_runner_refuses_version_mismatch(tmp_path: Path, monkeypatch):
    repo = _make_tiny_benchmark(tmp_path / "MMSkillRisk")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable = bin_dir / "skill-scanner"
    executable.write_text("#!/bin/sh\necho 'skill-scanner 2.3.2'\n", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    with pytest.raises(BenchmarkError, match="Expected Cisco Skill Scanner 2.3.3"):
        run_cisco_skill_scanner_baseline(repo, expected_version="2.3.3", output_dir=tmp_path / "raw")
