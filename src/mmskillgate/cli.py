from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .benchmark import run_mmskillrisk_ablation
from .integrity import generate_keypair, sign_manifest, verify_manifest, write_manifest
from .multimodal import OpenAICompatibleVLM
from .reporting import report_to_sarif
from .scanner import ANALYSIS_PROFILES, scan_skill

EXIT_CODES = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "SCAN_FAILED": 3}


def _write_json(payload: dict, output: str | None) -> None:
    rendered = json.dumps(payload, ensure_ascii=False, indent=2)
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Report written: {path}")
    else:
        print(rendered)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mmskillgate", description="Multimodal security audit and integrity verification for Agent Skills")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan one Agent Skill directory")
    scan.add_argument("skill_dir", help="Path to a skill directory containing SKILL.md")
    scan.add_argument("--output", "-o", help="Write the report to this path")
    scan.add_argument("--format", choices=("json", "sarif"), default="json", help="Report format (default: json)")
    privacy = scan.add_mutually_exclusive_group()
    privacy.add_argument("--redact", action="store_true", help="Export only decision, hash, rule IDs and limited coverage")
    privacy.add_argument("--include-raw", action="store_true", help="Retain provider replies in private JSON reports")
    scan.add_argument("--manifest-out", help="Write a separate integrity snapshot to this path")
    scan.add_argument("--vlm", action="store_true", help="Enable the explicitly configured OpenAI-compatible VLM")
    scan.add_argument("--ocr-languages", default="eng+chi_sim", help="Tesseract language list; default: eng+chi_sim")
    scan.add_argument("--max-images-for-vlm", type=int, default=8)
    scan.add_argument("--max-files", type=int, default=2000, help="Maximum number of files to inventory")
    scan.add_argument("--max-file-bytes", type=int, default=12 * 1024 * 1024, help="Maximum bytes per file")
    scan.add_argument("--max-text-chars", type=int, default=30_000, help="Maximum text characters sent per VLM context")
    scan.add_argument("--analysis-profile", choices=tuple(ANALYSIS_PROFILES), default="full", help="Select a detector ablation profile")

    vlm_check = sub.add_parser("vlm-check", help="Probe the configured OpenAI-compatible text and vision endpoint")
    vlm_check.add_argument("--skip-vision", action="store_true", help="Only probe model discovery and text inference")
    vlm_check.add_argument("--output", "-o", help="Write the probe result to this path")

    benchmark = sub.add_parser("benchmark", help="Run static package screening on a local MMSkillRisk clone")
    benchmark.add_argument("benchmark_name", choices=("mmskillrisk",), help="Public benchmark adapter")
    benchmark.add_argument("--repo-root", required=True, help="Path to a local MMSkillRisk repository clone")
    benchmark.add_argument("--profiles", nargs="+", choices=tuple(ANALYSIS_PROFILES), default=["rules"], help="One or more ablation profiles")
    benchmark.add_argument("--limit-per-class", type=int, help="Optional pilot limit for each class (benign/malicious)")
    benchmark.add_argument("--vlm", action="store_true", help="Enable the explicitly configured OpenAI-compatible VLM")
    benchmark.add_argument("--ocr-languages", default="eng+chi_sim")
    benchmark.add_argument("--max-images-for-vlm", type=int, default=8)
    benchmark.add_argument("--output", "-o", help="Write the ablation report to this path")

    verify = sub.add_parser("verify", help="Verify a skill directory against a previously generated snapshot")
    verify.add_argument("skill_dir")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--public-key", help="Trusted Ed25519 public key for signed manifests")
    verify.add_argument("--output", "-o")

    snapshot = sub.add_parser("snapshot", help="Create a SHA-256 integrity snapshot without security analysis")
    snapshot.add_argument("skill_dir")
    snapshot.add_argument("--output", "-o", required=True)

    keygen = sub.add_parser("keygen", help="Generate an Ed25519 signing key pair")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)

    sign = sub.add_parser("sign", help="Sign an integrity snapshot with an Ed25519 private key")
    sign.add_argument("--manifest", required=True)
    sign.add_argument("--private-key", required=True)
    sign.add_argument("--output", "-o", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            if args.include_raw and args.format != "json":
                raise ValueError("--include-raw requires JSON output")
            vlm = None
            if args.vlm and ANALYSIS_PROFILES[args.analysis_profile]["vlm_views"]:
                vlm = OpenAICompatibleVLM.from_env()
                if vlm is None:
                    print("ERROR: --vlm requires MMSKILLGATE_VLM_BASE_URL and MMSKILLGATE_VLM_MODEL.", file=sys.stderr)
                    return 3
            report = scan_skill(
                args.skill_dir, vlm=vlm, ocr_languages=args.ocr_languages,
                max_images_for_vlm=args.max_images_for_vlm, max_files=args.max_files,
                max_file_bytes=args.max_file_bytes, analysis_profile=args.analysis_profile,
                max_text_chars=args.max_text_chars,
            )
            if args.format == "sarif":
                payload = report_to_sarif(report, redact=args.redact)
            else:
                payload = report.to_dict(redact=args.redact, include_raw=args.include_raw)
            if args.include_raw and args.output:
                path = Path(args.output)
                path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(payload, stream, ensure_ascii=False, indent=2)
                    stream.write("\n")
            else:
                _write_json(payload, args.output)
            if args.manifest_out:
                manifest = write_manifest(
                    args.skill_dir, args.manifest_out, expected_root_hash=report.root_hash,
                    max_files=args.max_files, max_file_bytes=args.max_file_bytes,
                )
                print(f"Integrity snapshot written: {args.manifest_out} ({manifest['root_hash']})", file=sys.stderr)
            return EXIT_CODES[report.decision]
        if args.command == "vlm-check":
            vlm = OpenAICompatibleVLM.from_env()
            if vlm is None:
                print("ERROR: vlm-check requires MMSKILLGATE_VLM_BASE_URL and MMSKILLGATE_VLM_MODEL.", file=sys.stderr)
                return 3
            result = vlm.probe(include_vision=not args.skip_vision)
            _write_json(result, args.output)
            return 0
        if args.command == "benchmark":
            vlm = None
            vlm_profiles = {"text-vlm", "image-vlm", "joint-vlm", "full"}
            requests_model = any(profile in vlm_profiles for profile in args.profiles)
            if requests_model and not args.vlm:
                print("ERROR: VLM benchmark profiles require --vlm to authorize sending text and images to the configured endpoint.", file=sys.stderr)
                return 3
            if requests_model:
                vlm = OpenAICompatibleVLM.from_env()
                if vlm is None:
                    print("ERROR: VLM benchmark profiles require MMSKILLGATE_VLM_BASE_URL and MMSKILLGATE_VLM_MODEL.", file=sys.stderr)
                    return 3
            result = run_mmskillrisk_ablation(
                args.repo_root,
                profiles=args.profiles,
                vlm=vlm,
                limit_per_class=args.limit_per_class,
                ocr_languages=args.ocr_languages,
                max_images_for_vlm=args.max_images_for_vlm,
            )
            _write_json(result, args.output)
            return 0
        if args.command == "verify":
            result = verify_manifest(args.skill_dir, args.manifest, public_key_path=args.public_key)
            _write_json(result, args.output)
            return 0 if result["matched"] else 2
        if args.command == "snapshot":
            result = write_manifest(args.skill_dir, args.output)
            print(json.dumps({"output": args.output, "root_hash": result["root_hash"]}, ensure_ascii=False))
            return 0
        if args.command == "keygen":
            passphrase = os.getenv("MMSKILLGATE_SIGNING_KEY_PASSPHRASE")
            result = generate_keypair(args.private_key, args.public_key, passphrase=passphrase)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "sign":
            passphrase = os.getenv("MMSKILLGATE_SIGNING_KEY_PASSPHRASE")
            result = sign_manifest(args.manifest, args.private_key, args.output, passphrase=passphrase)
            print(json.dumps({"output": args.output, "algorithm": result["signature"]["algorithm"], "public_key_sha256": result["signature"]["public_key_sha256"]}, ensure_ascii=False))
            return 0
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
