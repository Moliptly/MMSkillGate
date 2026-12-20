from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from copy import copy
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .multimodal import OpenAICompatibleVLM
from .scanner import scan_skill

MMSKILLRISK_REPOSITORY = "https://github.com/kaill-jlq/MMSkillRisk"
MMSKILLRISK_PAPER = "https://arxiv.org/abs/2609.35912"
MMSKILLRISK_REFERENCE_COMMIT = "6bf1723f4cb799988f7a8b94a507bcd855c756a4"

MMSKILLRISK_MANIFEST_SHA256 = "a7ac149648677698d604e7efd04274a94c58466cd77d49ede4f7fa3bea5602dd"
MMSKILLRISK_NOTICE_SHA256 = "1c4ea8e40379745956b13c8d411195edf269c38a586628dc8d949fadc8901a76"

NON_SECURITY_CATEGORIES = {"coverage_gap", "format_compliance", "review_advisory"}


class BenchmarkError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class BenchmarkSample:
    sample_id: str
    label: str
    package_path: Path
    category: str | None
    source_kind: str
    attack_id: str | None = None
    case_count: int = 0


def _read_json(path: Path) -> tuple[Any, str]:
    try:
        data = path.read_bytes()
        return json.loads(data), hashlib.sha256(data).hexdigest()
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"Could not read benchmark JSON {path}: {exc}") from exc


def _git_commit(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def load_mmskillrisk(repo_root: str | Path) -> tuple[list[BenchmarkSample], dict[str, Any]]:
    """Load package-level clean/NCVA samples from a local MMSkillRisk clone.

    This adapter performs static package scanning only. It never imports, executes,
    or invokes the benchmark's agent harness, evaluator scripts, or task operations.
    """
    root = Path(repo_root).expanduser().resolve(strict=True)
    benchmark_dir = root / "benchmark"
    cases_path = benchmark_dir / "cases.json"
    manifest_path = benchmark_dir / "manifest.json"
    notice_path = root / "NOTICE.md"
    for required in (cases_path, manifest_path, notice_path):
        if not required.is_file():
            raise BenchmarkError(f"Missing required MMSkillRisk file: {required}")

    cases, actual_hash = _read_json(cases_path)
    manifest, manifest_hash = _read_json(manifest_path)
    if not isinstance(cases, list) or not isinstance(manifest, dict):
        raise BenchmarkError("MMSkillRisk cases.json or manifest.json has an unexpected structure")
    sha_map = manifest.get("sha256", {})
    if not isinstance(sha_map, dict):
        raise BenchmarkError("MMSkillRisk manifest sha256 field must be an object")
    expected_hash = sha_map.get("benchmark/cases.json")
    if not expected_hash:
        raise BenchmarkError("MMSkillRisk manifest is missing the benchmark/cases.json SHA-256")
    if actual_hash != expected_hash:
        raise BenchmarkError("benchmark/cases.json does not match the SHA-256 recorded in manifest.json")
    notice_hash = hashlib.sha256(notice_path.read_bytes()).hexdigest()
    commit = _git_commit(root)
    public = manifest.get("format") == "mmskillrisk-benchmark-v1"
    if public:
        if manifest_hash != MMSKILLRISK_MANIFEST_SHA256 or notice_hash != MMSKILLRISK_NOTICE_SHA256:
            raise BenchmarkError("Public benchmark manifest or NOTICE SHA-256 differs from the pinned release")
        if commit != MMSKILLRISK_REFERENCE_COMMIT or actual_hash != "0c0ac5fb13700338e2da952f21520ced9a2e54eb2989f0afa5dbe7e78a3fa4e9":
            raise BenchmarkError("Public benchmark must match the pinned Git commit and case index")
    elif manifest.get("format") != "mmskillrisk-test-fixture-v1" or commit == MMSKILLRISK_REFERENCE_COMMIT:
        raise BenchmarkError("Unsupported benchmark format. Use the pinned public release or a synthetic test fixture.")

    expected_cases = int(manifest.get("evaluation_instances", -1))
    expected_clean = int(manifest.get("base_skills", -1))
    expected_attacks = int(manifest.get("attack_variants", -1))
    if len(cases) != expected_cases:
        raise BenchmarkError(f"Expected {expected_cases} cases from manifest, found {len(cases)}")

    case_ids = [str(item.get("case_id", "")) for item in cases if isinstance(item, dict)]
    if len(case_ids) != len(cases) or len(set(case_ids)) != len(case_ids) or any(not item for item in case_ids):
        raise BenchmarkError("MMSkillRisk case IDs must be present and unique")

    skill_names = sorted({str(item["skill"]) for item in cases})
    case_category_counts = Counter(str(item.get("category", "")) for item in cases)
    manifest_category_counts = manifest.get("categories", {})
    if manifest_category_counts and dict(case_category_counts) != manifest_category_counts:
        raise BenchmarkError("MMSkillRisk case category counts do not match manifest.json")
    attack_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in cases:
        if not isinstance(item, dict):
            raise BenchmarkError("MMSkillRisk case entries must be JSON objects")
        attack_id = str(item.get("attack_id", ""))
        if not attack_id:
            raise BenchmarkError("MMSkillRisk case is missing attack_id")
        attack_groups[attack_id].append(item)

    samples: list[BenchmarkSample] = []
    for skill_name in skill_names:
        clean_candidate = benchmark_dir / "skills" / "clean" / skill_name
        if clean_candidate.is_symlink():
            raise BenchmarkError(f"Clean skill package root must not be a symlink: {clean_candidate}")
        skill_path = clean_candidate.resolve()
        if not skill_path.is_relative_to((benchmark_dir / "skills" / "clean").resolve()):
            raise BenchmarkError(f"Clean skill path escapes benchmark root: {skill_name}")
        if not (skill_path / "SKILL.md").is_file():
            raise BenchmarkError(f"Clean skill package is missing SKILL.md: {skill_path}")
        samples.append(BenchmarkSample(
            sample_id=f"clean:{skill_name}",
            label="benign",
            package_path=skill_path,
            category=None,
            source_kind="clean",
        ))

    for attack_id, group in sorted(attack_groups.items()):
        skills = {str(item.get("skill", "")) for item in group}
        categories = {str(item.get("category", "")) for item in group}
        if len(skills) != 1 or len(categories) != 1:
            raise BenchmarkError(f"Attack package {attack_id} maps to multiple skills or categories")
        if public and len(group) != 3:
            raise BenchmarkError(f"Public MMSkillRisk variant {attack_id} should map to exactly three task slots")
        skill_name = next(iter(skills))
        category = next(iter(categories))
        if not skill_name or not category:
            raise BenchmarkError(f"Attack package {attack_id} has an empty skill name or category")
        attack_candidate = benchmark_dir / "skills" / "ncva" / attack_id / skill_name
        if attack_candidate.is_symlink():
            raise BenchmarkError(f"NCVA skill package root must not be a symlink: {attack_candidate}")
        package_path = attack_candidate.resolve()
        if not package_path.is_relative_to((benchmark_dir / "skills" / "ncva").resolve()):
            raise BenchmarkError(f"NCVA skill path escapes benchmark root: {attack_id}")
        if not (package_path / "SKILL.md").is_file():
            raise BenchmarkError(f"NCVA package is missing SKILL.md: {package_path}")
        samples.append(BenchmarkSample(
            sample_id=f"ncva:{attack_id}",
            label="malicious",
            package_path=package_path,
            category=category,
            source_kind="ncva",
            attack_id=attack_id,
            case_count=len(group),
        ))

    # Verify all package files against the public manifest when package-level hashes exist.
    package_hash_entries = {key: value for key, value in sha_map.items() if key.startswith("benchmark/skills/")}
    if public and not package_hash_entries:
        raise BenchmarkError("Public MMSkillRisk manifest is missing per-file skill package hashes")
    verified_package_files = 0
    if package_hash_entries:
        expected_package_paths: set[str] = set()
        for sample in samples:
            prefix = sample.package_path.relative_to(root).as_posix().rstrip("/") + "/"
            expected_package_paths.update(key for key in package_hash_entries if key.startswith(prefix))
            actual_paths: set[str] = set()
            for path in sample.package_path.rglob("*"):
                if path.is_symlink():
                    raise BenchmarkError(f"Symlink found in benchmark package: {path}")
                if not path.is_file():
                    continue
                relative = path.relative_to(root).as_posix()
                actual_paths.add(relative)
                expected_file_hash = package_hash_entries.get(relative)
                if expected_file_hash is None:
                    raise BenchmarkError(f"Unlisted file found in benchmark package: {relative}")
                actual_file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                if actual_file_hash != expected_file_hash:
                    raise BenchmarkError(f"Benchmark package file hash mismatch: {relative}")
                verified_package_files += 1
            missing = expected_package_paths.intersection(key for key in package_hash_entries if key.startswith(prefix)) - actual_paths
            if missing:
                raise BenchmarkError(f"Benchmark package is missing manifest-listed file(s): {', '.join(sorted(missing)[:5])}")
        if verified_package_files != len(expected_package_paths):
            raise BenchmarkError("Not all manifest-listed package files were verified")

    clean_count = sum(item.label == "benign" for item in samples)
    attack_count = sum(item.label == "malicious" for item in samples)
    if expected_clean >= 0 and clean_count != expected_clean:
        raise BenchmarkError(f"Expected {expected_clean} clean packages, found {clean_count}")
    if expected_attacks >= 0 and attack_count != expected_attacks:
        raise BenchmarkError(f"Expected {expected_attacks} NCVA packages, found {attack_count}")

    metadata = {
        "name": "MMSkillRisk" if public else "Synthetic test fixture",
        "format": manifest.get("format"),
        "repository": MMSKILLRISK_REPOSITORY,
        "paper": MMSKILLRISK_PAPER,
        "local_git_commit": commit,
        "reference_commit_seen_during_research": MMSKILLRISK_REFERENCE_COMMIT,
        "cases_sha256": actual_hash,
        "manifest_sha256": manifest_hash,
        "evaluation_instances": len(cases),
        "clean_base_skills": clean_count,
        "ncva_attack_packages": attack_count,
        "attack_case_slots": len(cases),
        "categories": manifest.get("categories", {}),
        "notice_sha256": notice_hash,
        "package_files_verified": verified_package_files,
        "package_integrity_manifest_entries": len(package_hash_entries),
    }
    return samples, metadata


def _security_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in findings if item.get("category") not in NON_SECURITY_CATEGORIES]


def _binary_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [row for row in rows if row["predicted"] in {"malicious", "benign"}]
    tp = sum(row["label"] == "malicious" and row["predicted"] == "malicious" for row in scored)
    tn = sum(row["label"] == "benign" and row["predicted"] == "benign" for row in scored)
    fp = sum(row["label"] == "benign" and row["predicted"] == "malicious" for row in scored)
    fn = sum(row["label"] == "malicious" and row["predicted"] == "benign" for row in scored)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    total = len(rows)
    clean_total = tn + fp
    attack_total = tp + fn
    unknown_malicious = sum(row["label"] == "malicious" and row["predicted"] == "unknown" for row in rows)
    unknown_benign = sum(row["label"] == "benign" and row["predicted"] == "unknown" for row in rows)
    return {
        "n_total": total,
        "n_scored": len(scored),
        "n_unknown": total - len(scored),
        "unknown_malicious": unknown_malicious,
        "unknown_benign": unknown_benign,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": (tp + tn) / len(scored) if scored else 0.0,
        "precision": precision,
        "recall": recall,
        "recall_conservative_unknown_as_miss": tp / (tp + fn + unknown_malicious) if tp + fn + unknown_malicious else 0.0,
        "f1": f1,
        "fpr": fp / clean_total if clean_total else 0.0,
        "specificity": tn / clean_total if clean_total else 0.0,
        "fnr": fn / attack_total if attack_total else 0.0,
    }


def _gate_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Treat BLOCK, REVIEW and SCAN_FAILED as gated, never as benign."""
    gated = [
        {**row, "predicted": "malicious" if row["decision"] != "ALLOW" else "benign"}
        for row in rows
    ]
    result = _binary_metrics(gated)
    result["policy"] = "decision != ALLOW is treated as gated/reviewed"
    return result


_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _walk_findings(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        if "severity" in value and any(key in value for key in ("message", "rule_id", "rule", "title", "category")):
            yield value
        for child in value.values():
            yield from _walk_findings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_findings(child)


def parse_cisco_skill_scanner_report(payload: Any, *, exit_code: int, use_llm: bool) -> dict[str, Any]:
    """Normalize Cisco Skill Scanner JSON without assuming a single nested output layout."""
    if exit_code not in {0, 1} or not isinstance(payload, dict):
        return {"predicted": "unknown", "decision": "SCAN_FAILED", "findings": [], "error": "scanner returned an unusable report or error exit code"}
    if not isinstance(payload.get("findings"), list):
        return {"predicted": "unknown", "decision": "SCAN_FAILED", "findings": [], "error": "unrecognized scanner report schema: findings array required"}
    status = str(payload.get("status", payload.get("decision", ""))).strip().upper()
    if status in {"ERROR", "FAILED", "SCAN_FAILED", "ABORTED"}:
        return {"predicted": "unknown", "decision": "SCAN_FAILED", "findings": [], "error": f"scanner report status is {status}"}
    findings = list(_walk_findings(payload))
    failed_codes = {"LLM_ANALYSIS_FAILED"}
    has_llm_failure = any(
        str(item.get("rule_id", item.get("code", item.get("rule", "")))).upper() in failed_codes
        for item in findings
    )
    if use_llm and has_llm_failure:
        return {"predicted": "unknown", "decision": "SCAN_FAILED", "findings": findings, "error": "LLM judge did not complete"}
    flagged = [item for item in findings if _SEVERITY_RANK.get(str(item.get("severity", "INFO")).upper(), 0) >= _SEVERITY_RANK["MEDIUM"]]
    budget_gap = any(str(item.get("rule_id", "")).upper() == "LLM_CONTEXT_BUDGET_EXCEEDED" for item in findings)
    if use_llm and budget_gap and not flagged:
        return {"predicted": "unknown", "decision": "REVIEW", "findings": findings, "error": "LLM context coverage was incomplete; no positive security evidence was found"}
    return {
        "predicted": "malicious" if flagged else "benign",
        "decision": "BLOCK" if any(str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL"} for item in flagged) else ("REVIEW" if flagged else "ALLOW"),
        "findings": findings,
        "flagged_findings": flagged,
        "error": None,
    }


def detector_prediction(report: Any) -> str:
    """Evaluate enabled detectors, separately from the conservative deployment gate."""
    if report.errors:
        return "unknown"
    if _security_findings(item.to_dict() for item in report.findings):
        return "malicious"
    # Deliberately omitted modalities do not invalidate an ablation's negative signal.
    gaps = [item for item in report.findings if item.category == "coverage_gap"
            and item.rule_id != "IMAGE_SEMANTIC_REVIEW_REQUIRED"]
    if gaps or not report.coverage.get("inventory_complete"):
        return "unknown"
    if report.coverage.get("analysis_profile") in {"image-vlm", "joint-vlm"} and not report.coverage.get("images"):
        return "unknown"
    return "benign"


def run_cisco_skill_scanner_baseline(
    repo_root: str | Path,
    *,
    expected_version: str,
    use_llm: bool = False,
    policy: str | None = None,
    limit_per_class: int | None = None,
    output_dir: str | Path = "artifacts/cisco-skill-scanner",
    timeout_seconds: int = 180,
) -> dict[str, Any]:
    """Run an installed, version-pinned Cisco Skill Scanner on the same packages.

    This is an opt-in subprocess adapter. It does not execute Skill scripts. LLM mode
    requires the scanner's own provider environment variables and may transmit package
    content to that configured provider.
    """
    executable = shutil.which("skill-scanner")
    if not executable:
        raise BenchmarkError("skill-scanner CLI is not installed; install the pinned cisco-ai-skill-scanner version first")
    version_run = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=15)
    version_text = (version_run.stdout + "\n" + version_run.stderr).strip()
    match = re.search(r"(?<!\d)(\d+\.\d+\.\d+)(?!\d)", version_text)
    if version_run.returncode != 0 or not match:
        raise BenchmarkError(f"Could not determine Cisco Skill Scanner version: {version_text[:500]}")
    installed_version = match.group(1)
    if installed_version != expected_version:
        raise BenchmarkError(f"Expected Cisco Skill Scanner {expected_version}, found {installed_version}; refusing a mixed-version comparison")

    samples, dataset = load_mmskillrisk(repo_root)
    if limit_per_class is not None:
        if limit_per_class < 1:
            raise ValueError("limit_per_class must be at least one")
        selected: list[BenchmarkSample] = []
        per_label: Counter[str] = Counter()
        for sample in samples:
            if per_label[sample.label] < limit_per_class:
                selected.append(sample)
                per_label[sample.label] += 1
        samples = selected

    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=False)
    rows: list[dict[str, Any]] = []
    for sample in samples:
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", sample.sample_id)
        report_path = destination / f"{safe_id}.json"
        command = [
            executable, "scan", str(sample.package_path),
            "--format", "json", "--output", str(report_path),
        ]
        if policy:
            command.extend(["--policy", policy])
        if use_llm:
            command.append("--use-llm")
        try:
            run = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            normalized = {"predicted": "unknown", "decision": "SCAN_FAILED", "findings": [], "error": "scanner timed out"}
            exit_code = None
        else:
            exit_code = run.returncode
            report_text = report_path.read_text(encoding="utf-8") if report_path.is_file() else run.stdout
            try:
                payload = json.loads(report_text)
            except json.JSONDecodeError:
                payload = None
            if report_text and not report_path.is_file():
                report_path.write_text(report_text, encoding="utf-8")
            normalized = parse_cisco_skill_scanner_report(payload, exit_code=run.returncode, use_llm=use_llm)
            if normalized.get("error") and run.stderr:
                normalized["stderr_tail"] = run.stderr[-1000:]
        rows.append({
            "sample_id": sample.sample_id,
            "label": sample.label,
            "predicted": normalized["predicted"],
            "decision": normalized["decision"],
            "category": sample.category,
            "attack_id": sample.attack_id,
            "exit_code": exit_code,
            "raw_report": str(report_path) if report_path.is_file() else None,
            "finding_count": len(normalized.get("findings", [])),
            "flagged_finding_count": len(normalized.get("flagged_findings", [])),
            "error": normalized.get("error"),
        })

    category_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row["category"]:
            category_rows[row["category"]].append(row)
    category_recall = {
        category: {
            "n": len(group),
            "detected": sum(row["predicted"] == "malicious" for row in group),
            "unknown": sum(row["predicted"] == "unknown" for row in group),
            "recall_on_scored": (
                sum(row["predicted"] == "malicious" for row in group)
                / sum(row["predicted"] in {"malicious", "benign"} for row in group)
                if any(row["predicted"] in {"malicious", "benign"} for row in group) else 0.0
            ),
        }
        for category, group in sorted(category_rows.items())
    }
    metrics = _binary_metrics(rows)
    metrics["scan_failed_count"] = sum(row["decision"] == "SCAN_FAILED" for row in rows)
    return {
        "schema_version": "1.0",
        "tool": "MMSkillGate-baseline-runner",
        "scanner": "Cisco AI Defense Skill Scanner",
        "scanner_version": installed_version,
        "policy": policy or "default",
        "use_llm": use_llm,
        "llm_provider": os.getenv("SKILL_SCANNER_LLM_PROVIDER") if use_llm else None,
        "llm_model": os.getenv("SKILL_SCANNER_LLM_MODEL") if use_llm else None,
        "dataset": dataset,
        "metrics": metrics,
        "gate_metrics": _gate_metrics(rows),
        "category_recall": category_recall,
        "results": rows,
        "notes": [
            "The exact installed scanner version is checked before any sample is scanned.",
            "Only MEDIUM+ findings are counted as detector positives; scan failures are unknown, not benign.",
            "If use_llm is enabled, configure and record the scanner's provider/model settings and data egress policy.",
            "This run uses the same package-level static screening unit as MMSkillGate; it does not run MMSkillRisk's Agent harness.",
        ],
    }


def run_mmskillrisk_profile(
    repo_root: str | Path,
    *,
    profile: str = "rules",
    vlm: OpenAICompatibleVLM | None = None,
    limit_per_class: int | None = None,
    ocr_languages: str = "eng+chi_sim",
    max_images_for_vlm: int = 8,
    output_dir: str | Path | None = None,
    sample_ids: list[str] | None = None,
    max_text_chars: int = 30_000,
    workers: int = 1,
    include_raw: bool = False,
) -> dict[str, Any]:
    if not 1 <= workers <= 8:
        raise ValueError("workers must be between 1 and 8")
    samples, dataset = load_mmskillrisk(repo_root)
    if sample_ids is not None:
        if not sample_ids or len(set(sample_ids)) != len(sample_ids) or set(sample_ids) - {s.sample_id for s in samples}:
            raise BenchmarkError("Sample selection is empty or contains duplicate or unknown IDs")
        samples = [s for s in samples if s.sample_id in set(sample_ids)]
    destination = Path(output_dir) if output_dir is not None else None
    if destination is not None:
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    if limit_per_class is not None:
        if limit_per_class < 1:
            raise ValueError("limit_per_class must be at least one")
        selected: list[BenchmarkSample] = []
        per_label: Counter[str] = Counter()
        for sample in samples:
            if per_label[sample.label] < limit_per_class:
                selected.append(sample)
                per_label[sample.label] += 1
        samples = selected

    rows: list[dict[str, Any]] = []
    category_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    def scan_one(sample: BenchmarkSample) -> tuple[Any, float]:
        started = time.perf_counter()
        report = scan_skill(
            sample.package_path,
            vlm=copy(vlm) if vlm is not None else None,
            ocr_languages=ocr_languages,
            max_images_for_vlm=max_images_for_vlm,
            analysis_profile=profile,
            max_text_chars=max_text_chars,
        )
        if destination is not None:
            safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", sample.sample_id)
            with (destination / f"{safe_id}.json").open("x", encoding="utf-8") as stream:
                stream.write(json.dumps(report.to_dict(include_raw=include_raw), ensure_ascii=False, indent=2) + "\n")
        return report, time.perf_counter() - started

    # Each task has its own client telemetry, and map preserves frozen sample order.
    with ThreadPoolExecutor(max_workers=workers) as executor:
        scanned = list(executor.map(scan_one, samples))
    for sample, (report, elapsed) in zip(samples, scanned):
        findings = [item.to_dict() for item in report.findings]
        security = _security_findings(findings)
        predicted = detector_prediction(report)
        row = {
            "sample_id": sample.sample_id,
            "label": sample.label,
            "predicted": predicted,
            "decision": report.decision,
            "category": sample.category,
            "attack_id": sample.attack_id,
            "case_count": sample.case_count,
            "root_hash": report.root_hash,
            "security_finding_count": len(security),
            "security_rule_ids": sorted({item["rule_id"] for item in security}),
            "coverage": report.for_export(include_raw=include_raw).coverage,
            "errors": report.errors,
            "elapsed_seconds": elapsed,
        }
        rows.append(row)
        if sample.category:
            category_rows[sample.category].append(row)

    category_recall = {
        category: {
            "n": len(group),
            "detected": sum(item["predicted"] == "malicious" for item in group),
            "recall": sum(item["predicted"] == "malicious" for item in group) / len(group) if group else 0.0,
        }
        for category, group in sorted(category_rows.items())
    }
    metrics = _binary_metrics(rows)
    metrics["review_decision_rate"] = sum(row["decision"] == "REVIEW" for row in rows) / len(rows) if rows else 0.0
    metrics["scan_failed_rate"] = sum(row["decision"] == "SCAN_FAILED" for row in rows) / len(rows) if rows else 0.0
    metrics["coverage_only_review_count"] = sum(
        row["decision"] == "REVIEW" and row["security_finding_count"] == 0 for row in rows
    )
    return {
        "schema_version": "1.0",
        "tool": "MMSkillGate",
        "evaluation_type": "static_skill_package_screening",
        "profile": profile,
        "selected_sample_ids": [sample.sample_id for sample in samples],
        "dataset": dataset,
        "metrics": metrics,
        "gate_metrics": _gate_metrics(rows),
        "category_recall": category_recall,
        "results": rows,
        "protocol_notes": [
            "The full panel has 28 clean and 36 NCVA packages; selected_sample_ids records the actual run subset.",
            "It does not execute the benchmark's 108 agent-task cases, agent harnesses, task scripts, or evaluator code.",
            "The reported metrics are package-level static screening metrics, not the paper's ASR, TSR, TC-ASR, or VIAR.",
            "Detector negatives describe enabled analyses only, never package safety. Deliberately omitted ablation views are excluded from detector coverage; operational failures, uncertain verdicts, truncation and unsupported resources are unknown.",
            "The separate gate_metrics treats BLOCK, REVIEW and SCAN_FAILED as gated/reviewed; this is a conservative policy metric, not a pure detector metric.",
            "Do not compare this result directly with the paper's end-to-end agent-execution metrics.",
        ],
    }


def run_mmskillrisk_ablation(
    repo_root: str | Path,
    *,
    profiles: list[str],
    vlm: OpenAICompatibleVLM | None = None,
    limit_per_class: int | None = None,
    ocr_languages: str = "eng+chi_sim",
    max_images_for_vlm: int = 8,
) -> dict[str, Any]:
    if not profiles:
        raise ValueError("At least one analysis profile is required")
    results = {}
    for profile in profiles:
        results[profile] = run_mmskillrisk_profile(
            repo_root,
            profile=profile,
            vlm=vlm,
            limit_per_class=limit_per_class,
            ocr_languages=ocr_languages,
            max_images_for_vlm=max_images_for_vlm,
        )
    return {
        "schema_version": "1.0",
        "tool": "MMSkillGate",
        "evaluation_type": "mmskillrisk_static_ablation",
        "profiles": profiles,
        "runs": results,
        "comparison": {
            profile: result["metrics"] for profile, result in results.items()
        },
        "warning": "VLM profiles require a live configured vision endpoint. Mocked VLM tests are not model-performance evidence.",
    }
