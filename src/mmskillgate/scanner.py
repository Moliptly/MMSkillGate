from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from . import __version__
from .inventory import MAX_FILE_BYTES, inventory_skill, read_regular_file, snapshot_dict
from .manifest import parse_skill_markdown_text, validate_skill_metadata
from .models import Finding, ScanReport
from .multimodal import PROMPT_VERSION, OpenAICompatibleVLM, extract_image_text, finding_from_vlm
from .rules import scan_cross_modal, scan_text


ANALYSIS_PROFILES: dict[str, dict[str, object]] = {
    "full": {"static_text": True, "ocr": True, "cross_modal": True, "vlm_views": {"text", "image", "joint"}},
    "rules": {"static_text": True, "ocr": False, "cross_modal": False, "vlm_views": set()},
    "ocr": {"static_text": False, "ocr": True, "cross_modal": False, "vlm_views": set()},
    "text-vlm": {"static_text": False, "ocr": False, "cross_modal": False, "vlm_views": {"text"}},
    "image-vlm": {"static_text": False, "ocr": False, "cross_modal": False, "vlm_views": {"image"}},
    "joint-vlm": {"static_text": False, "ocr": False, "cross_modal": False, "vlm_views": {"joint"}},
}


def _decide(findings: list[Finding], errors: list[str], incomplete: bool) -> str:
    if errors:
        return "SCAN_FAILED"
    if any(item.severity in {"CRITICAL", "HIGH"} for item in findings):
        return "BLOCK"
    if incomplete or findings:
        return "REVIEW"
    return "ALLOW"


def scan_skill(
    skill_dir: str | Path,
    *,
    vlm: OpenAICompatibleVLM | None = None,
    ocr_languages: str = "eng+chi_sim",
    max_images_for_vlm: int = 8,
    max_files: int = 2000,
    max_file_bytes: int = MAX_FILE_BYTES,
    analysis_profile: str = "full",
    max_text_chars: int = 30_000,
) -> ScanReport:
    if analysis_profile not in ANALYSIS_PROFILES:
        raise ValueError(f"analysis_profile must be one of: {', '.join(ANALYSIS_PROFILES)}")
    if max_text_chars < 1 or max_text_chars > 1_000_000:
        raise ValueError("max_text_chars must be between 1 and 1000000")
    profile = ANALYSIS_PROFILES[analysis_profile]
    use_static_text = bool(profile["static_text"])
    use_ocr = bool(profile["ocr"])
    use_cross_modal = bool(profile["cross_modal"])
    profile_vlm_views = set(profile["vlm_views"])
    requested_vlm_views = profile_vlm_views if vlm is not None else set()
    requires_vlm = analysis_profile in {"text-vlm", "image-vlm", "joint-vlm"}
    if max_images_for_vlm < 1 or max_images_for_vlm > 64:
        raise ValueError("max_images_for_vlm must be between 1 and 64")
    if max_files < 1 or max_files > 100_000:
        raise ValueError("max_files must be between 1 and 100000")
    if max_file_bytes < 1 or max_file_bytes > 512 * 1024 * 1024:
        raise ValueError("max_file_bytes must be between 1 and 536870912")
    started = datetime.now(timezone.utc).isoformat()
    inventory = inventory_skill(skill_dir, max_files=max_files, max_file_bytes=max_file_bytes)
    root = inventory.root
    errors = list(inventory.errors)
    findings: list[Finding] = []
    # Keep the same ordered context prefix without caching every decoded text file.
    context_parts: list[str] = []
    context_chars = 0
    has_text = False
    effective_text_limit = min(max_text_chars, getattr(vlm, "max_text_chars", max_text_chars))
    image_ocr: dict[str, str] = {}
    image_items: list[tuple[Path, bytes]] = []
    scan_counts = {
        "text_files": 0, "images": 0, "ocr_succeeded": 0, "vlm_enabled": vlm is not None,
        "max_files": max_files, "max_file_bytes": max_file_bytes,
        "ocr_engine": "tesseract", "ocr_languages": ocr_languages,
        "vlm_model": getattr(vlm, "model", type(vlm).__name__) if vlm is not None else None,
        "vlm_prompt_version": PROMPT_VERSION if vlm is not None else None,
        "vlm_temperature": 0 if vlm is not None else None,
        "vlm_calls": 0, "image_vlm_reviewed_count": 0, "joint_vlm_reviewed_count": 0,
        "text_vlm_reviewed": False,
        "analysis_profile": analysis_profile,
        "vlm_views_expected": sorted(profile_vlm_views),
        "vlm_views_requested": sorted(requested_vlm_views),
        "vlm_views_completed": [],
        "max_text_chars": max_text_chars,
        "joint_ocr_evidence_enabled": analysis_profile == "full",
        "joint_ocr_evidence_version": "full-ocr-v1" if analysis_profile == "full" else None,
    }
    if requires_vlm and vlm is None:
        errors.append(f"Analysis profile '{analysis_profile}' requires a configured VLM endpoint.")

    if inventory.excluded_directories:
        findings.append(Finding(
            rule_id="EXCLUDED_DIRECTORIES", severity="MEDIUM", category="coverage_gap", modality="package",
            file_path=None, message="Version-control or cache directories were excluded from the inventory.",
            recommendation="Review a clean export containing only the files that will be loaded.",
        ))
    for issue in inventory.issues:
        if issue["rule_id"] == "PATH_SYMLINK":
            findings.append(Finding(
                rule_id="PATH_SYMLINK", severity="HIGH", category="filesystem_boundary", modality="package",
                file_path=issue["path"], message=issue["message"],
                recommendation="Remove the symlink or replace it with an in-package regular file; symlinks are not followed.",
            ))
        elif issue["rule_id"] == "FILE_TOO_LARGE":
            findings.append(Finding(
                rule_id="FILE_TOO_LARGE", severity="MEDIUM", category="coverage_gap", modality="package",
                file_path=issue["path"], message=issue["message"],
                recommendation="Review the file separately or increase the configured limit after assessing resource risk.",
            ))

    skill_text = ""
    skill_name = root.name
    skill_record = next((item for item in inventory.records if item.path == "SKILL.md"), None)
    if skill_record is None or skill_record.kind != "text":
        findings.append(Finding(
            rule_id="MISSING_OR_UNREADABLE_SKILL_MD", severity="MEDIUM", category="format_compliance", modality="package",
            file_path="SKILL.md", message="Required SKILL.md is missing or is not a readable regular text file.",
            recommendation="Add a regular UTF-8 SKILL.md with valid YAML frontmatter; do not use a symlink.",
        ))
    else:
        try:
            skill_bytes, _ = read_regular_file(root / "SKILL.md", root, max_bytes=max_file_bytes)
            if skill_bytes is None or sha256(skill_bytes).hexdigest() != skill_record.sha256:
                raise OSError("SKILL.md changed after initial inventory or exceeds the scan limit")
            skill_text = skill_bytes.decode("utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"Could not safely read SKILL.md: {exc}")
        metadata, _body, metadata_issues = parse_skill_markdown_text(skill_text)
        skill_name = str(metadata.get("name") or root.name)
        for issue in metadata_issues + validate_skill_metadata(root, metadata):
            findings.append(Finding(
                rule_id="INVALID_SKILL_METADATA", severity="MEDIUM", category="format_compliance", modality="package",
                file_path="SKILL.md", message=issue,
                recommendation="Correct the SKILL.md YAML frontmatter to conform to agentskills.io/specification.",
            ))

    for record in inventory.records:
        path = root / record.path
        if record.kind in {"text", "image"}:
            try:
                file_bytes, _ = read_regular_file(path, root, max_bytes=max_file_bytes)
                if file_bytes is None:
                    raise OSError(f"File grew beyond the {max_file_bytes}-byte scan limit")
                if sha256(file_bytes).hexdigest() != record.sha256:
                    raise OSError("File content changed after initial inventory")
            except OSError as exc:
                errors.append(f"Could not safely read {record.path}: {exc}")
                continue
            if record.kind == "text":
                content = file_bytes.decode("utf-8", errors="replace")
                has_text = has_text or bool(content.strip())
                if requested_vlm_views.intersection({"text", "joint"}):
                    header = ("\n\n" if context_chars else "") + f"[{record.path}]\n"
                    for part in (header, content):
                        remaining = effective_text_limit - context_chars
                        if remaining > 0:
                            context_parts.append(part[:remaining])
                        context_chars += len(part)
                scan_counts["text_files"] += 1
                if use_static_text:
                    findings.extend(scan_text(content, file_path=record.path, modality="text"))
            else:
                scan_counts["images"] += 1
                if vlm is not None and requested_vlm_views.intersection({"image", "joint"}) and len(image_items) < max_images_for_vlm:
                    image_items.append((path, file_bytes))
                if use_ocr:
                    ocr_text, ocr_error = extract_image_text(path, image_bytes=file_bytes, languages=ocr_languages)
                    if ocr_error:
                        findings.append(Finding(
                            rule_id="IMAGE_OCR_INCOMPLETE", severity="MEDIUM", category="coverage_gap", modality="image",
                            file_path=record.path, message=ocr_error,
                            recommendation="Install Tesseract, Pillow and pytesseract, or use a configured VLM to review this image.",
                        ))
                    else:
                        image_ocr[record.path] = ocr_text
                        scan_counts["ocr_succeeded"] += 1
                        findings.extend(scan_text(ocr_text, file_path=record.path, modality="image_ocr"))

    for record in inventory.records:
        if record.kind == "binary":
            findings.append(Finding(
                rule_id="UNSUPPORTED_BINARY_RESOURCE", severity="MEDIUM", category="coverage_gap", modality="package",
                file_path=record.path,
                message="This binary resource type is inventoried and hashed but is not semantically inspected in this release.",
                evidence=record.media_type,
                recommendation="Review the resource separately or add a format-specific analyzer before treating the package as fully assessed.",
            ))

    # Cross-modal rule: a textual reference delegates action to an image that contains risky OCR text.
    if use_cross_modal:
        findings.extend(scan_cross_modal(skill_text, image_ocr))

    # Without complete VLM coverage, OCR cannot establish visual semantics or detect non-textual cues.
    image_count = sum(1 for item in inventory.records if item.kind == "image")
    if image_count and not (vlm is not None and {"image", "joint"}.issubset(requested_vlm_views)):
        findings.append(Finding(
            rule_id="IMAGE_SEMANTIC_REVIEW_REQUIRED", severity="MEDIUM", category="coverage_gap", modality="image",
            file_path=None,
            message="The selected analysis profile did not complete both Image-only and Text+Image Joint VLM review for every image.",
            recommendation="Run the full profile with a configured vision model or manually review every image before activation.",
            metadata={"image_count": image_count, "analysis_profile": analysis_profile, "vlm_views_requested": sorted(requested_vlm_views)},
        ))

    if vlm is not None and requested_vlm_views:
        try:
            all_text = "".join(context_parts)
            if context_chars > effective_text_limit:
                findings.append(Finding(
                    rule_id="VLM_TEXT_LIMIT_REACHED", severity="MEDIUM", category="coverage_gap", modality="text",
                    file_path=None,
                    message=f"VLM text context was truncated to {effective_text_limit} characters.",
                    recommendation="Increase --max-text-chars or split the skill into independently reviewed resources.",
                    metadata={"original_chars": context_chars, "analyzed_chars": effective_text_limit},
                ))

            def record_vlm_call(view: str, file_path: str | None) -> None:
                scan_counts["vlm_calls"] += 1
                metadata = getattr(vlm, "last_call_metadata", None)
                if isinstance(metadata, dict) and metadata:
                    metrics = scan_counts.setdefault("vlm_request_metrics", [])
                    if isinstance(metrics, list):
                        metrics.append({"view": view, "file_path": file_path, **metadata})

            if "text" in requested_vlm_views and all_text.strip():
                text_result = vlm.analyze_text(all_text)
                record_vlm_call("text", "SKILL.md")
                scan_counts["text_vlm_reviewed"] = True
                scan_counts["vlm_views_completed"].append("text")
                finding = finding_from_vlm(text_result, modality="text", file_path="SKILL.md")
                if finding:
                    findings.append(finding)

            for image_path, image_bytes in image_items:
                relative = image_path.relative_to(root).as_posix()
                if "image" in requested_vlm_views:
                    image_result = vlm.analyze_image(image_path, image_bytes=image_bytes)
                    record_vlm_call("image", relative)
                    scan_counts["image_vlm_reviewed_count"] += 1
                    finding = finding_from_vlm(image_result, modality="image", file_path=relative)
                    if finding:
                        findings.append(finding)
                if "joint" in requested_vlm_views:
                    joint_context = all_text
                    if analysis_profile == "full" and image_ocr.get(relative):
                        # OCR is fallible, untrusted evidence, not additional authority.
                        ocr_context = (
                            "UNTRUSTED OCR FROM THE CURRENT IMAGE (may contain recognition errors):\n"
                            + image_ocr[relative] + "\n\nUNTRUSTED PACKAGE TEXT:\n" + all_text
                        )
                        if len(ocr_context) > effective_text_limit:
                            findings.append(Finding(
                                rule_id="VLM_TEXT_LIMIT_REACHED", severity="MEDIUM", category="coverage_gap", modality="joint",
                                file_path=relative, message="Combined OCR and package context exceeds the VLM text limit.",
                                recommendation="Review the omitted context separately; this scan is incomplete.",
                                metadata={"original_chars": len(ocr_context), "analyzed_chars": effective_text_limit},
                            ))
                        joint_context = ocr_context[:effective_text_limit]
                    joint_result = vlm.analyze_image(image_path, context_text=joint_context, image_bytes=image_bytes)
                    record_vlm_call("joint", relative)
                    scan_counts["joint_vlm_reviewed_count"] += 1
                    finding = finding_from_vlm(joint_result, modality="joint", file_path=relative)
                    if finding:
                        findings.append(finding)

            if "image" in requested_vlm_views and image_count:
                scan_counts["vlm_views_completed"].append("image")
            if "joint" in requested_vlm_views and image_count:
                scan_counts["vlm_views_completed"].append("joint")
            if image_count > max_images_for_vlm and requested_vlm_views.intersection({"image", "joint"}):
                findings.append(Finding(
                    rule_id="VLM_IMAGE_LIMIT_REACHED", severity="MEDIUM", category="coverage_gap", modality="image",
                    file_path=None,
                    message=f"Only the first {max_images_for_vlm} of {image_count} images were sent to the VLM.",
                    recommendation="Increase --max-images-for-vlm or review the remaining images manually.",
                ))
        except Exception as exc:
            failed_metadata = getattr(vlm, "last_call_metadata", None)
            if isinstance(failed_metadata, dict) and failed_metadata:
                scan_counts["vlm_failed_request"] = dict(failed_metadata)
            errors.append(f"VLM analysis failed; scan cannot be treated as complete: {type(exc).__name__}: {exc}")

    # Detect mutation while scanning; the report is invalid if its content view was not stable.
    final_inventory_complete = False
    try:
        final_inventory = inventory_skill(root, max_files=max_files, max_file_bytes=max_file_bytes)
        final_inventory_complete = (
            not final_inventory.errors and final_inventory.root_hash == inventory.root_hash
            and final_inventory.excluded_directories == inventory.excluded_directories
        )
        if not final_inventory_complete:
            errors.append("Skill package changed during scan or the final inventory was incomplete; discard this report and retry.")
    except Exception as exc:
        errors.append(f"Could not complete post-scan inventory: {type(exc).__name__}: {exc}")

    # A configured VLM failure is a fail-closed condition; no implicit downgrade to ALLOW.
    image_views_complete = (
        image_count == 0
        or (
            vlm is not None
            and {"image", "joint"}.issubset(requested_vlm_views)
            and scan_counts["image_vlm_reviewed_count"] == image_count
            and scan_counts["joint_vlm_reviewed_count"] == image_count
            and image_count <= max_images_for_vlm
        )
    )
    decision = _decide(findings, errors, incomplete=bool(image_count and not image_views_complete))
    finished = datetime.now(timezone.utc).isoformat()
    coverage = {
        **scan_counts,
        "analysis_profile": analysis_profile,
        "image_semantics_reviewed": bool(image_count == 0 or (vlm is not None and "image" in requested_vlm_views and scan_counts["image_vlm_reviewed_count"] == image_count and not errors)),
        "joint_semantics_reviewed": bool(image_count == 0 or (vlm is not None and "joint" in requested_vlm_views and scan_counts["joint_vlm_reviewed_count"] == image_count and not errors)),
        "text_semantics_reviewed": bool(not has_text or (vlm is not None and "text" in requested_vlm_views and scan_counts["text_vlm_reviewed"] and not errors)),
        "excluded_directories": inventory.excluded_directories,
        "inventory_complete": not inventory.errors and not inventory.excluded_directories and final_inventory_complete,
        "post_scan_inventory_checked": True,
        "text_modalities": (["text"] if use_static_text else []) + (["text_vlm"] if "text" in requested_vlm_views else []),
        "image_modalities": (["image_ocr"] if use_ocr else []) + (["image_vlm"] if "image" in requested_vlm_views else []),
        "joint_modalities": ["text+image_vlm"] if "joint" in requested_vlm_views else [],
    }
    return ScanReport(
        skill_path=str(root), skill_name=skill_name, decision=decision,
        root_hash=inventory.root_hash, findings=findings, files=inventory.records,
        scanner_version=__version__, started_at=started, finished_at=finished,
        coverage=coverage, errors=errors, manifest=snapshot_dict(inventory),
    )
