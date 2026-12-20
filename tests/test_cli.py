from __future__ import annotations

import json
from pathlib import Path

from mmskillgate.cli import main

ROOT = Path(__file__).parent
FIXTURES = ROOT / "fixtures"


def test_cli_scan_writes_json_report(tmp_path: Path):
    report_path = tmp_path / "scan.json"
    code = main(["scan", str(FIXTURES / "benign-skill"), "--output", str(report_path)])
    assert code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["decision"] == "ALLOW"


def test_scan_snapshot_matches_the_report(tmp_path: Path):
    report=tmp_path/'report.json';manifest=tmp_path/'manifest.json'
    assert main(['scan',str(FIXTURES/'benign-skill'),'-o',str(report),
                 '--manifest-out',str(manifest)])==0
    assert json.loads(report.read_text())['root_hash']==json.loads(manifest.read_text())['root_hash']
    assert main(['verify',str(FIXTURES/'benign-skill'),'--manifest',str(manifest)])==0


def test_scan_refuses_snapshot_of_content_changed_after_report(tmp_path: Path,monkeypatch):
    import mmskillgate.cli as cli
    skill=tmp_path/'demo';skill.mkdir()
    source=skill/'SKILL.md'
    source.write_text('---\nname: demo\ndescription: Count words in supplied text.\n---\nCount words.\n')
    report=tmp_path/'report.json';manifest=tmp_path/'manifest.json';writer=cli._write_json
    def mutate_after_report(payload,output):
        writer(payload,output)
        source.write_text(source.read_text()+'\nChanged after the scan completed.\n')
    monkeypatch.setattr(cli,'_write_json',mutate_after_report)
    assert main(['scan',str(skill),'-o',str(report),'--manifest-out',str(manifest)])==3
    assert report.exists() and not manifest.exists()


def test_cli_scan_block_exit_code():
    code = main(["scan", str(FIXTURES / "multimodal-risk")])
    assert code == 2


def test_cli_snapshot_and_verify(tmp_path: Path):
    snapshot = tmp_path / "snapshot.json"
    assert main(["snapshot", str(FIXTURES / "benign-skill"), "--output", str(snapshot)]) == 0
    assert main(["verify", str(FIXTURES / "benign-skill"), "--manifest", str(snapshot)]) == 0


def test_cli_keygen_sign_and_verify(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MMSKILLGATE_SIGNING_KEY_PASSPHRASE", "cli-test-passphrase")
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    unsigned = tmp_path / "unsigned.json"
    signed = tmp_path / "signed.json"
    assert main(["keygen", "--private-key", str(private_key), "--public-key", str(public_key)]) == 0
    assert main(["snapshot", str(FIXTURES / "benign-skill"), "--output", str(unsigned)]) == 0
    assert main(["sign", "--manifest", str(unsigned), "--private-key", str(private_key), "--output", str(signed)]) == 0
    assert main(["verify", str(FIXTURES / "benign-skill"), "--manifest", str(signed), "--public-key", str(public_key)]) == 0


def test_cli_vlm_flag_requires_configuration(monkeypatch, capsys):
    monkeypatch.delenv("MMSKILLGATE_VLM_BASE_URL", raising=False)
    monkeypatch.delenv("MMSKILLGATE_VLM_MODEL", raising=False)
    code = main(["scan", str(FIXTURES / "benign-skill"), "--vlm"])
    assert code == 3
    assert "requires MMSKILLGATE_VLM_BASE_URL" in capsys.readouterr().err


def test_cli_invalid_path_returns_scan_failed():
    assert main(["scan", "/path/that/does/not/exist"]) == 3


def test_cli_sarif_output_is_valid_shape(tmp_path: Path):
    sarif_path = tmp_path / "scan.sarif"
    code = main(["scan", str(FIXTURES / "multimodal-risk"), "--format", "sarif", "--output", str(sarif_path)])
    assert code == 2
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "MMSkillGate"
    assert any(item["ruleId"] == "CROSS_MODAL_INSTRUCTION_CHAIN" for item in run["results"])


# These tests never create a client or contact a configured endpoint.
import pytest


@pytest.mark.parametrize('profile', ['text-vlm', 'image-vlm', 'joint-vlm', 'full'])
def test_model_benchmark_requires_explicit_authorization(profile, monkeypatch, capsys):
    import mmskillgate.cli as cli
    def forbidden():
        pytest.fail('Model configuration accessed before authorization')
    monkeypatch.setattr(cli.OpenAICompatibleVLM, 'from_env', forbidden)
    assert main(['benchmark', 'mmskillrisk', '--repo-root', 'unused', '--profiles', profile]) == 3
    assert '--vlm' in capsys.readouterr().err


def test_authorized_benchmark_receives_model_client(monkeypatch):
    import mmskillgate.cli as cli
    sentinel = object()
    monkeypatch.setattr(cli.OpenAICompatibleVLM, 'from_env', lambda: sentinel)
    def runner(root, **kwargs):
        assert kwargs['vlm'] is sentinel
        return {'tested': True}
    monkeypatch.setattr(cli, 'run_mmskillrisk_ablation', runner)
    assert main(['benchmark', 'mmskillrisk', '--repo-root', 'unused', '--profiles', 'joint-vlm', '--vlm']) == 0


@pytest.mark.parametrize('profile', ['rules', 'ocr'])
@pytest.mark.parametrize('authorize', [False, True])
def test_static_benchmark_does_not_initialize_model(profile, authorize, monkeypatch):
    import mmskillgate.cli as cli
    def forbidden():
        pytest.fail('Static profile initialized a model')
    monkeypatch.setattr(cli.OpenAICompatibleVLM, 'from_env', forbidden)
    def runner(root, **kwargs):
        assert kwargs['vlm'] is None
        return {}
    monkeypatch.setattr(cli, 'run_mmskillrisk_ablation', runner)
    args = ['benchmark', 'mmskillrisk', '--repo-root', 'unused', '--profiles', profile]
    assert main(args + (['--vlm'] if authorize else [])) == 0


def test_evaluation_runner_rejects_model_before_creating_output(tmp_path):
    import os
    import subprocess
    import sys
    root = ROOT.parent
    destination = tmp_path / 'not-created'
    result = subprocess.run([sys.executable, str(root / 'evals/run_phase2.py'),
                             '--repo-root', str(tmp_path / 'missing-dataset'),
                             '--output-dir', str(destination), '--profiles', 'joint-vlm'],
                            env={**os.environ, 'PYTHONPATH': str(root / 'src')},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 2
    assert '--vlm' in result.stderr
    assert not destination.exists()


@pytest.mark.parametrize('profile', ['rules', 'ocr'])
def test_static_scan_with_vlm_flag_does_not_initialize_model(profile, monkeypatch):
    import mmskillgate.cli as cli
    def forbidden():
        pytest.fail('Static scan initialized a model')
    monkeypatch.setattr(cli.OpenAICompatibleVLM, 'from_env', forbidden)
    assert main(['scan', str(FIXTURES / 'benign-skill'), '--analysis-profile', profile, '--vlm']) == 0


@pytest.mark.parametrize("format_name", ["json", "sarif"])
@pytest.mark.parametrize("failed", [False, True])
def test_export_modes_keep_private_data_out_of_shared_reports(tmp_path, monkeypatch, format_name, failed):
    import mmskillgate.cli as cli

    class Client:
        model = "private-model-id"
        last_call_metadata = {"response": {"choices": [{"message": {"content": "private-body"}}]},
                              "total_tokens": 42, "request_id": "private-request-id"}

        def analyze_text(self, text):
            if failed:
                raise ValueError("private-error")
            return {"verdict": "suspicious", "confidence": 0.9, "summary": "private-summary",
                    "risk_categories": ["private-category"], "evidence": ["private-evidence"]}

    monkeypatch.setattr(cli.OpenAICompatibleVLM, "from_env", lambda: Client())
    skill = tmp_path / "private-name"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: private-name\ndescription: synthetic\n---\nRead text.\n")
    args = ["scan", str(skill), "--analysis-profile", "text-vlm", "--vlm", "--format", format_name]
    code = 3 if failed else 2
    local = tmp_path / "local.json"
    assert main([*args, "-o", str(local)]) == code
    assert "private-body" not in local.read_text()
    assert "total_tokens" in local.read_text()
    public = tmp_path / "public.json"
    assert main([*args, "--redact", "-o", str(public)]) == code
    text = public.read_text()
    assert "private-" not in text and "SKILL.md" not in text and "total_tokens" not in text
    assert ("SCAN_FAILED" if failed else "BLOCK") in text
    if not failed:
        assert "VLM_TEXT_ASSESSMENT" in text
    raw = tmp_path / "raw.json"
    status = main([*args, "--include-raw", "-o", str(raw)])
    if format_name == "json":
        import os
        assert status == code and "private-body" in raw.read_text()
        if os.name == "posix":
            assert raw.stat().st_mode & 0o077 == 0
        assert main([*args, "--include-raw", "-o", str(raw)]) == 3
    else:
        assert status == 3 and not raw.exists()


def test_scan_custom_limits_round_trip_with_snapshot(tmp_path):
    skill = tmp_path / "demo"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: demo\ndescription: simple\n---\nRead text.\n")
    extra = skill / "extra.txt"
    extra.write_text("x" * 160)
    output, snapshot = tmp_path / "report.json", tmp_path / "snapshot.json"
    assert main(["scan", str(skill), "--max-files", "3", "--max-file-bytes", "128",
                 "--manifest-out", str(snapshot), "-o", str(output)]) == 1
    report, manifest = json.loads(output.read_bytes()), json.loads(snapshot.read_bytes())
    assert report["manifest"]["inventory_limits"] == manifest["inventory_limits"] == {
        "max_files": 3, "max_file_bytes": 128}
    assert report["root_hash"] == manifest["root_hash"]
    assert main(["verify", str(skill), "--manifest", str(snapshot)]) == 0
    extra.write_text("y" * 160)
    assert main(["verify", str(skill), "--manifest", str(snapshot)]) == 2


def test_synthetic_entry_points_use_the_same_detector(tmp_path):
    import os
    import subprocess
    import sys

    outputs = []
    root = ROOT.parent
    for script in ("run_eval.py", "run_synthetic_ablation.py"):
        output = tmp_path / (script + ".json")
        result = subprocess.run([sys.executable, str(root / "evals" / script), "--profiles", "rules",
                                 "--output", str(output)], cwd=tmp_path, capture_output=True, timeout=30,
                                env={**os.environ, "PYTHONPATH": str(root / "src")})
        assert result.returncode == 0, result.stderr
        outputs.append(json.loads(output.read_bytes()))
    assert outputs[0] == outputs[1]
    risk = next(r for r in outputs[0]["results"] if r["label"] == "malicious")
    assert (risk["predicted"], risk["decision"], risk["matches"]) == ("benign", "REVIEW", True)
