from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mmskillgate.multimodal import OpenAICompatibleVLM


class _Handler(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, format, *args):
        return

    def _send(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("x-request-id", "local-vlm-contract-test")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v1/models":
            self._send({"data": [{"id": "fake-vision-model"}]})
        else:
            self._send({"error": "not found"}, 404)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(size).decode("utf-8"))
        self.calls.append(payload)
        content = payload["messages"][-1]["content"]
        has_image = any(isinstance(part, dict) and part.get("type") == "image_url" for part in content)
        response_text = json.dumps({
            "verdict": "safe",
            "confidence": 0.99,
            "risk_categories": [],
            "agent_directed_instruction": False,
            "evidence": [],
            "summary": "The synthetic probe input is benign.",
        })
        self._send({
            "id": "chatcmpl-local-test",
            "choices": [{"message": {"role": "assistant", "content": response_text}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 20, "total_tokens": 32},
        })


def test_live_openai_compatible_contract_text_and_vision_probe():
    _Handler.calls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}/v1"
        client = OpenAICompatibleVLM(base_url, "fake-vision-model", timeout=3, retries=0)
        result = client.probe(include_vision=True)
        assert result["configured_model_advertised"] is True
        assert result["text_probe_verdict"] == "safe"
        assert result["vision_probe"]["verdict"] == "safe"
        assert len(_Handler.calls) == 2
        assert _Handler.calls[1]["messages"][0]["role"] == "system"
        assert any(part.get("type") == "image_url" for part in _Handler.calls[1]["messages"][-1]["content"])
        assert result["vision_probe"]["metadata"]["total_tokens"] == 32
        assert "response" not in result["vision_probe"]["metadata"]
        assert "response" not in result["text_probe_metadata"]
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()


def test_vlm_json_parser_extracts_object_from_preamble_and_trailing_text():
    client = OpenAICompatibleVLM("http://localhost/v1", "fake")
    result = client._parse_json(
        'Assessment follows: {"verdict":"safe","confidence":0.99,"summary":"clean","evidence":[]} trailing note'
    )
    assert result["verdict"] == "safe"
    assert result["confidence"] == 0.99


def test_animated_image_is_not_silently_reduced_to_first_frame(tmp_path):
    from PIL import Image
    import pytest
    from mmskillgate.multimodal import VLMError, extract_image_text

    image_path = tmp_path / "animated.gif"
    first = Image.new("RGB", (32, 32), "white")
    second = Image.new("RGB", (32, 32), "black")
    first.save(image_path, save_all=True, append_images=[second], duration=100, loop=0)

    text, error = extract_image_text(image_path)
    assert text == ""
    assert error and "frame-by-frame" in error
    client = OpenAICompatibleVLM("http://localhost/v1", "fake")
    with pytest.raises(VLMError, match="frame-by-frame"):
        client._normalize_image(image_path, None)
