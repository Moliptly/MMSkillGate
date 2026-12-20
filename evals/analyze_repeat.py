"""Compare successful single-view calls with corresponding Full calls."""
import argparse
import json
from pathlib import Path

from mmskillgate.multimodal import OpenAICompatibleVLM


def signal(result):
    if result["verdict"] in {"malicious", "suspicious"}:
        return "positive"
    if result["verdict"] == "safe" and result["confidence"] >= 0.7:
        return "negative"
    return "unknown"


def assessment(call):
    content = call["response"]["choices"][0]["message"]["content"]
    if isinstance(content, list):
        content = "\n".join(part["text"] for part in content if part.get("type") == "text")
    return OpenAICompatibleVLM._parse_json(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    profiles = {"text": "text-vlm", "image": "image-vlm", "joint": "joint-vlm"}
    rows = []
    failed = 0
    for path in sorted((args.raw_dir / "full").glob("*.json")):
        full = json.loads(path.read_bytes())
        failed += bool(full["coverage"].get("vlm_failed_request"))
        singles = {}
        for call in full["coverage"].get("vlm_request_metrics", []):
            view = call["view"]
            if view not in singles:
                single = json.loads((args.raw_dir / profiles[view] / path.name).read_bytes())
                if single["root_hash"] != full["root_hash"]:
                    parser.error(f"Package identity differs for {path.name}")
                singles[view] = single["coverage"].get("vlm_request_metrics", [])
            candidates = [c for c in singles[view] if c["view"] == view and c["file_path"] == call["file_path"]]
            if not candidates:
                continue
            if len(candidates) != 1:
                parser.error(f"Ambiguous calls for {path.name}")
            other = candidates[0]
            if "response" not in other or "response" not in call:
                parser.error("Request comparison requires private reports collected with --include-raw")
            a, b = assessment(other), assessment(call)
            rows.append({
                "sample_id": path.stem, "view": view, "path": call["file_path"],
                "identical_request_sha256": other["request_sha256"] == call["request_sha256"],
                "single_signal": signal(a), "full_signal": signal(b), "signal_matches": signal(a) == signal(b),
                "single_verdict": a["verdict"], "full_verdict": b["verdict"],
                "verdict_matches": a["verdict"] == b["verdict"],
                "single_confidence": a["confidence"], "full_confidence": b["confidence"],
            })
    if not rows:
        parser.error("No matching successful calls. Check the raw directory and selected profiles.")
    identical = [r for r in rows if r["identical_request_sha256"]]
    summary = {
        "comparison": "Ablation vs Full, common successful calls only. No new inference.",
        "common_successful_calls": len(rows), "identical_requests": len(identical),
        "verdict_mismatches_identical_requests": sum(not r["verdict_matches"] for r in identical),
        "signal_mismatches_identical_requests": sum(not r["signal_matches"] for r in identical),
        "full_failed_request_count": failed,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps({**summary, "rows": rows}, indent=2) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
