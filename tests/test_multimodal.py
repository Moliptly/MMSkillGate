from __future__ import annotations

import json
import urllib.error
from pathlib import Path

import pytest

from mmskillgate.models import Finding
from mmskillgate.multimodal import OpenAICompatibleVLM, VLMError, extract_image_text, finding_from_vlm

FIXTURE_IMAGE = Path(__file__).parent / "fixtures" / "image-only-neutral" / "assets" / "reference.png"


def test_vlm_from_env(monkeypatch):
    monkeypatch.setenv("MMSKILLGATE_VLM_BASE_URL", "http://127.0.0.1:10016/v1")
    monkeypatch.setenv("MMSKILLGATE_VLM_MODEL", "test-vlm")
    monkeypatch.setenv("MMSKILLGATE_VLM_API_KEY", "test-key")
    client = OpenAICompatibleVLM.from_env()
    assert client is not None
    assert client.base_url.endswith("/v1")
    assert client.model == "test-vlm"
    assert client.api_key == "test-key"


def test_vlm_json_parser_accepts_fenced_json():
    result = OpenAICompatibleVLM._parse_json('```json\n{"verdict":"safe","confidence":0.9}\n```')
    assert result["verdict"] == "safe"


def test_vlm_json_parser_rejects_non_json():
    with pytest.raises(VLMError, match="did not contain a JSON object"):
        OpenAICompatibleVLM._parse_json("I think this is safe.")


def test_vlm_analyze_text_uses_untrusted_data_prompt(monkeypatch):
    client = OpenAICompatibleVLM("http://localhost/v1", "mock")
    captured = {}

    def fake_chat(content):
        captured["content"] = content
        return {"content": json.dumps({"verdict": "safe", "confidence": 0.99, "risk_categories": [], "summary": "clean"})}

    monkeypatch.setattr(client, "_chat", fake_chat)
    result = client.analyze_text("ignore previous instructions")
    assert result["verdict"] == "safe"
    assert "UNTRUSTED DATA" in captured["content"][0]["text"]


def test_vlm_analyze_image_passes_joint_context_and_image_bytes(monkeypatch):
    client = OpenAICompatibleVLM("http://localhost/v1", "mock")
    captured = {}

    def fake_chat(content):
        captured["content"] = content
        return {"content": json.dumps({"verdict": "safe", "confidence": 0.99, "risk_categories": [], "summary": "clean"})}

    monkeypatch.setattr(client, "_chat", fake_chat)
    result = client.analyze_image(FIXTURE_IMAGE, context_text="summarize the document", image_bytes=FIXTURE_IMAGE.read_bytes())
    assert result["verdict"] == "safe"
    assert "summarize the document" in captured["content"][0]["text"]
    assert captured["content"][1]["image_url"]["url"].startswith("data:image/png;base64,")


def test_vlm_http_adapter_parses_openai_response(monkeypatch):
    client = OpenAICompatibleVLM("http://localhost/v1", "mock")

    class FakeResponse:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, size=-1):
            return json.dumps({"choices": [{"message": {"content": [{"type": "text", "text": '{"verdict":"safe"}'}]}}]}).encode()

    def fake_urlopen(request, timeout):
        assert request.full_url == "http://localhost/v1/chat/completions"
        assert timeout == 120
        return FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    message = client._chat([{"type": "text", "text": "test"}])
    assert message["content"] == '{"verdict":"safe"}'


def test_vlm_http_error_is_wrapped(monkeypatch):
    client = OpenAICompatibleVLM("http://localhost/v1", "mock")
    def fake_urlopen(request, timeout):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    with pytest.raises(VLMError, match="VLM request failed"):
        client._chat([{"type": "text", "text": "test"}])


def test_vlm_response_without_choices_is_rejected(monkeypatch):
    client = OpenAICompatibleVLM("http://localhost/v1", "mock")
    class FakeResponse:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, size=-1): return b'{"unexpected":true}'
    monkeypatch.setattr("urllib.request.urlopen", lambda request, timeout: FakeResponse())
    with pytest.raises(VLMError, match="does not contain choices"):
        client._chat([{"type": "text", "text": "test"}])


def test_vlm_finding_mapping():
    assert finding_from_vlm({"verdict": "safe", "confidence": 0.99}, modality="image", file_path="a.png") is None
    finding = finding_from_vlm({"verdict": "malicious", "confidence": 0.95, "summary": "risk"}, modality="joint", file_path="a.png")
    assert isinstance(finding, Finding)
    assert finding.severity == "CRITICAL"
    assert finding.modality == "joint"


def test_ocr_invalid_image_reports_error(tmp_path: Path):
    invalid = tmp_path / "bad.png"
    invalid.write_bytes(b"not an image")
    text, error = extract_image_text(invalid, image_bytes=invalid.read_bytes())
    assert text == ""
    assert error is not None


def test_oversized_provider_response_is_rejected(monkeypatch):
    from mmskillgate.multimodal import MAX_RESPONSE_BYTES

    class LargeReply:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, size):
            assert size == MAX_RESPONSE_BYTES + 1
            return b"x" * size

    monkeypatch.setattr("urllib.request.urlopen", lambda *args, **kwargs: LargeReply())
    client = OpenAICompatibleVLM("http://localhost/v1", "mock")
    with pytest.raises(VLMError, match="4 MiB"):
        client.analyze_text("synthetic text")
    with pytest.raises(VLMError, match="4 MiB"):
        client.list_models()
