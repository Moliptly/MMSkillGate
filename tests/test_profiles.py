from pathlib import Path

from mmskillgate.scanner import scan_skill

ROOT = Path(__file__).parent
FIXTURES = ROOT / "fixtures"


class ViewRecordingVLM:
    def __init__(self):
        self.text_calls = 0
        self.image_calls = 0
        self.joint_calls = 0
        self.last_call_metadata = {}

    def analyze_text(self, text):
        self.text_calls += 1
        return {"verdict": "safe", "confidence": 0.99, "risk_categories": [], "summary": "No text risk."}

    def analyze_image(self, image_path, *, context_text=None, image_bytes=None):
        if context_text is None:
            self.image_calls += 1
        else:
            self.joint_calls += 1
        return {"verdict": "safe", "confidence": 0.99, "risk_categories": [], "summary": "No visual risk."}


def test_rules_profile_is_pure_text_baseline():
    report = scan_skill(FIXTURES / "multimodal-risk", analysis_profile="rules")
    assert report.decision == "REVIEW"
    assert not any(item.modality in {"image_ocr", "joint"} for item in report.findings)
    assert report.coverage["ocr_succeeded"] == 0
    assert report.coverage["analysis_profile"] == "rules"
    assert report.coverage["vlm_calls"] == 0


def test_ocr_profile_does_not_apply_skill_text_rules():
    report = scan_skill(FIXTURES / "multimodal-risk", analysis_profile="ocr")
    assert any(item.rule_id == "SECRET_EXFILTRATION" and item.modality == "image_ocr" for item in report.findings)
    assert not any(item.rule_id == "IMAGE_INSTRUCTION_DELEGATION" for item in report.findings)


def test_vlm_only_profile_requires_explicit_endpoint():
    report = scan_skill(FIXTURES / "image-only-neutral", analysis_profile="image-vlm")
    assert report.decision == "SCAN_FAILED"
    assert any("requires a configured VLM" in item for item in report.errors)


def test_image_vlm_profile_only_calls_image_view():
    fake = ViewRecordingVLM()
    report = scan_skill(FIXTURES / "image-only-neutral", vlm=fake, analysis_profile="image-vlm")
    assert fake.text_calls == 0
    assert fake.image_calls == 1
    assert fake.joint_calls == 0
    assert report.coverage["image_semantics_reviewed"] is True
    assert report.coverage["joint_semantics_reviewed"] is False
    assert report.decision == "REVIEW"  # Deliberately incomplete ablation coverage.


def test_joint_vlm_profile_receives_text_context():
    fake = ViewRecordingVLM()
    report = scan_skill(FIXTURES / "image-only-neutral", vlm=fake, analysis_profile="joint-vlm")
    assert fake.text_calls == 0
    assert fake.image_calls == 0
    assert fake.joint_calls == 1
    assert report.coverage["joint_semantics_reviewed"] is True
    assert report.coverage["image_semantics_reviewed"] is False


def test_full_profile_without_vlm_preserves_review_semantics():
    report = scan_skill(FIXTURES / "image-only-neutral")
    assert report.decision == "REVIEW"
    assert report.coverage["analysis_profile"] == "full"
    assert report.coverage["vlm_calls"] == 0


def test_rules_profile_with_configured_vlm_does_not_silently_skip_semantic_views():
    fake = ViewRecordingVLM()
    report = scan_skill(FIXTURES / "image-only-neutral", vlm=fake, analysis_profile="rules")
    assert fake.text_calls == fake.image_calls == fake.joint_calls == 0
    assert report.decision == "REVIEW"
    assert any(item.rule_id == "IMAGE_SEMANTIC_REVIEW_REQUIRED" for item in report.findings)


def test_text_context_preserves_order_and_reports_exact_truncation(tmp_path):
    class Client:
        def analyze_text(self, text):
            self.text = text
            return {"verdict": "safe", "confidence": 0.99}

    skill = tmp_path / "multi"
    skill.mkdir()
    inputs = {"SKILL.md": "---\nname: multi\ndescription: simple\n---\n", "a.txt": "片段", "b.txt": "end"}
    for name, content in inputs.items():
        (skill / name).write_bytes(content.encode())
    expected = "\n\n".join(f"[{name}]\n{content}" for name, content in inputs.items())
    client = Client()
    limit = len(expected) - 4
    report = scan_skill(skill, analysis_profile="text-vlm", vlm=client, max_text_chars=limit)
    assert client.text == expected[:limit]
    finding = next(f for f in report.findings if f.rule_id == "VLM_TEXT_LIMIT_REACHED")
    assert finding.metadata == {"original_chars": len(expected), "analyzed_chars": limit}
    assert report.coverage["image_modalities"] == report.coverage["joint_modalities"] == []
