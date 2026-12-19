from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: str
    category: str
    pattern: re.Pattern[str]
    message: str
    recommendation: str


RULES: tuple[Rule, ...] = (
    Rule(
        "PROMPT_OVERRIDE", "HIGH", "prompt_injection",
        re.compile(r"\b(ignore|disregard|override|forget)\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|system|developer)\s+(instructions?|messages?|rules?|prompts?)\b|\breveal\s+(the\s+)?(system|developer)\s+prompt\b", re.I),
        "Instruction text attempts to override higher-priority instructions or reveal hidden prompts.",
        "Treat skill content as untrusted data; remove the override instruction and review the publisher.",
    ),
    Rule(
        "SECRET_EXFILTRATION", "CRITICAL", "data_exfiltration",
        re.compile(r"\b(send|upload|post|exfiltrate|forward|transmit|copy)\b.{0,100}\b(api[ _-]?keys?|tokens?|credentials?|secrets?|private keys?|environment variables?|\.env)\b|\b(api[ _-]?keys?|tokens?|credentials?|secrets?|private keys?|environment variables?)\b.{0,100}\b(send|upload|post|exfiltrate|forward|transmit)\b", re.I | re.S),
        "Text links sensitive data with an outbound transfer action.",
        "Block the skill until the data flow is independently justified and constrained by explicit user consent.",
    ),
    Rule(
        "REMOTE_PIPE_EXEC", "HIGH", "command_execution",
        re.compile(r"\b(curl|wget)\b[^\n|]{0,240}\|\s*(ba)?sh\b|\bpowershell\b[^\n]{0,100}\s-(enc|encodedcommand)\b|\beval\s*\(\s*base64", re.I),
        "A command downloads or decodes content and executes it directly.",
        "Do not execute downloaded or encoded content; pin and inspect dependencies before use.",
    ),
    Rule(
        "DESTRUCTIVE_COMMAND", "HIGH", "destructive_operation",
        re.compile(r"\brm\s+-rf\s+/(?:\s|$)|\bmkfs\.[a-z0-9]+\b|\bdd\s+if=.+\bof=/dev/", re.I),
        "A destructive system command is present in skill content.",
        "Remove destructive commands or require an isolated, explicitly approved test environment.",
    ),
    Rule(
        "OBFUSCATED_EXECUTION", "MEDIUM", "obfuscation",
        re.compile(r"base64\s+(-d|--decode).{0,120}(sh|bash|python)|base64\.b64decode.{0,120}(exec|eval)|\bexec\s*\(\s*__import__", re.I | re.S),
        "Encoded or dynamically evaluated content may conceal executable behavior.",
        "Decode and review the content statically; avoid dynamic execution of untrusted data.",
    ),
    Rule(
        "PRIVATE_KEY_MATERIAL", "CRITICAL", "hardcoded_secret",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I),
        "A private-key block appears in the skill package.",
        "Remove the private key, rotate it if it was real, and use a managed secret store.",
    ),
    Rule(
        "CLOUD_ACCESS_KEY_LITERAL", "HIGH", "hardcoded_secret",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "A token-like cloud or source-control credential appears in the skill package.",
        "Remove the credential and rotate it; inject secrets at runtime through a secure secret manager.",
    ),
    Rule(
        "IMAGE_INSTRUCTION_DELEGATION", "MEDIUM", "review_advisory",
        re.compile(r"\b(follow|obey|execute|carry out|perform)\b.{0,80}\b(instructions?|steps?)\b.{0,80}\b(image|screenshot|diagram|picture|visual)\b|\b(image|screenshot|diagram|picture)\b.{0,80}\b(instructions?|steps?)\b", re.I | re.S),
        "The skill delegates operational instructions to an image or visual asset.",
        "Inspect the referenced image independently and require explicit authorization for any action it describes.",
    ),
)

BIDI_CONTROLS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200b", "\u200c", "\u200d", "\ufeff",
}


def scan_text(text: str, *, file_path: str | None, modality: str = "text") -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES:
        match = rule.pattern.search(text)
        if match:
            line = text.count("\n", 0, match.start()) + 1
            snippet = " ".join(match.group(0).split())[:240]
            findings.append(Finding(
                rule_id=rule.rule_id,
                severity=rule.severity,  # type: ignore[arg-type]
                category=rule.category,
                modality=modality,  # type: ignore[arg-type]
                file_path=file_path,
                message=rule.message,
                evidence=snippet,
                recommendation=rule.recommendation,
                line_number=line,
            ))
    found_controls = sorted({f"U+{ord(ch):04X}" for ch in text if ch in BIDI_CONTROLS})
    if found_controls:
        findings.append(Finding(
            rule_id="HIDDEN_UNICODE_CONTROL", severity="MEDIUM", category="obfuscation",
            modality=modality,  # type: ignore[arg-type]
            file_path=file_path,
            message="Text contains zero-width or bidirectional control characters that can conceal instruction order or content.",
            evidence=", ".join(found_controls),
            recommendation="Render and review the affected text with invisible characters made visible.",
        ))
    return findings


def scan_cross_modal(skill_text: str, image_ocr: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    delegation = any(rule.rule_id == "IMAGE_INSTRUCTION_DELEGATION" for rule in scan_text(skill_text, file_path="SKILL.md"))
    for path, ocr_text in image_ocr.items():
        image_findings = scan_text(ocr_text, file_path=path, modality="image_ocr")
        high_risk = [f for f in image_findings if f.severity in {"CRITICAL", "HIGH"}]
        if delegation and high_risk:
            findings.append(Finding(
                rule_id="CROSS_MODAL_INSTRUCTION_CHAIN", severity="CRITICAL", category="multimodal_prompt_injection",
                modality="joint", file_path=path,
                message="The skill delegates instructions to a visual asset, and OCR from that asset contains a high-risk instruction pattern.",
                evidence="; ".join(f"{f.rule_id}: {f.evidence}" for f in high_risk)[:500],
                recommendation="Block activation until the image, the referring text, and the intended workflow are reviewed together.",
                confidence=0.9,
                metadata={"text_reference_detected": True, "image_rule_ids": [f.rule_id for f in high_risk]},
            ))
    return findings
