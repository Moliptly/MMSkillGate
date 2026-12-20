"""Compute the post-hoc Text/Image OR and compare it with Joint, without inference."""
import argparse
import json
from pathlib import Path

from mmskillgate.benchmark import _binary_metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--run-dir", type=Path)
    source.add_argument("--records", type=Path, help="Public mmskillrisk.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.records:
        methods = json.loads(args.records.read_text(encoding="utf-8"))["methods"]
        source_rows = {method["id"]: method["samples"] for method in methods}
        if len(source_rows) != len(methods):
            parser.error("Duplicate method IDs")
    else:
        source_rows = {}
    views = {}
    for name in ("text-vlm", "image-vlm", "joint-vlm"):
        if args.run_dir:
            source_rows[name] = json.loads((args.run_dir / (name + ".json")).read_text(encoding="utf-8"))["results"]
        rows = source_rows.get(name, [])
        index = {r["sample_id"]: r for r in rows}
        if not rows or len(index) != len(rows):
            parser.error(f"Missing or duplicate samples in {name}")
        if any(r["predicted"] not in {"malicious", "benign", "unknown"} for r in rows):
            parser.error(f"Invalid prediction in {name}")
        views[name] = index
    text, image, joint = views.values()
    if not text.keys() == image.keys() == joint.keys():
        parser.error("Sample IDs differ across views")
    derived, strict, cleared, added = [], [], [], []
    for sid, t in text.items():
        i, j = image[sid], joint[sid]
        for field in ("label", "root_hash", "base_skill"):
            if not t.get(field) == i.get(field) == j.get(field):
                parser.error(f"Inconsistent {field} for {sid}")
        signals = {t["predicted"], i["predicted"]}
        pred = "malicious" if "malicious" in signals else ("benign" if signals == {"benign"} else "unknown")
        derived.append({"sample_id": sid, "label": t["label"], "predicted": pred})
        if t["label"] == "malicious" and signals == {"benign"} and j["predicted"] == "malicious":
            strict.append(sid)
        if t["label"] == "benign":
            if pred == "malicious" and j["predicted"] == "benign":
                cleared.append(sid)
            if pred != "malicious" and j["predicted"] == "malicious":
                added.append(sid)
    result = {"type": "post-hoc logical OR, no new inference or deployment decision",
              "unknown_policy": "Positive wins. Negative requires two negatives. Otherwise unknown.",
              "text_image_or": _binary_metrics(derived), "joint": _binary_metrics(list(joint.values())),
              "strict_joint_only_attack_ids": strict, "or_false_positives_cleared_by_joint": cleared,
              "new_joint_false_positives_vs_or": added, "rows": derived}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2))


if __name__ == "__main__":
    main()
