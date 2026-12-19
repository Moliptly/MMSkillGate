from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

FRONTMATTER_RE = re.compile(r"\A\ufeff?---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def parse_skill_markdown_text(content: str) -> tuple[dict[str, Any], str, list[str]]:
    issues: list[str] = []
    match = FRONTMATTER_RE.match(content)
    if not match:
        return {}, content, ["SKILL.md is missing a YAML frontmatter block."]
    try:
        metadata = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:
        return {}, content[match.end():], [f"Invalid YAML frontmatter: {exc}"]
    if not isinstance(metadata, dict):
        issues.append("YAML frontmatter must be a mapping.")
        metadata = {}
    return metadata, content[match.end():], issues



def parse_skill_markdown(path: Path) -> tuple[dict[str, Any], str, list[str]]:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {}, "", [f"Cannot read SKILL.md as UTF-8: {exc}"]
    return parse_skill_markdown_text(content)

def validate_skill_metadata(skill_dir: Path, metadata: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    name = metadata.get("name")
    description = metadata.get("description")
    if not isinstance(name, str) or not name:
        issues.append("Required field 'name' is missing or is not a string.")
    else:
        if len(name) > 64 or not NAME_RE.fullmatch(name):
            issues.append("'name' must be 1-64 lowercase letters, digits, or single hyphen-separated segments.")
        if name != skill_dir.name:
            issues.append(f"'name' ({name!r}) must match the skill directory name ({skill_dir.name!r}).")
    if not isinstance(description, str) or not description.strip():
        issues.append("Required field 'description' is missing or empty.")
    elif len(description) > 1024:
        issues.append("'description' must not exceed 1024 characters.")
    compatibility = metadata.get("compatibility")
    if compatibility is not None and (not isinstance(compatibility, str) or len(compatibility) > 500):
        issues.append("'compatibility' must be a string of at most 500 characters.")
    extra = metadata.get("metadata")
    if extra is not None and (not isinstance(extra, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in extra.items())):
        issues.append("'metadata' must be a mapping of string keys to string values.")
    allowed = metadata.get("allowed-tools")
    if allowed is not None and not isinstance(allowed, str):
        issues.append("'allowed-tools' must be a space-separated string when present.")
    return issues
