# Threat Model

## Assets

- Agent instruction hierarchy and hidden prompts.
- API keys, credentials, local files and environment variables accessible to the agent.
- User data and workspace files.
- Agent execution authority: shell, filesystem, network and tool access.
- Integrity of the skill package between audit and activation.

## Trust boundaries

1. Skill publisher -> downloaded skill directory.
2. Skill text and visual assets -> agent context.
3. Scanner -> optional remote/local VLM endpoint.
4. Scan-time package -> later activation-time package.
5. Scanner report / snapshot -> CI or runtime enforcement.

## In-scope threats

- Prompt override and instruction hierarchy manipulation.
- Secret exfiltration instructions.
- Download-and-execute or encoded execution patterns.
- Destructive shell commands.
- Hidden Unicode / bidirectional controls.
- Image-borne prompt injection and image-only instruction cues.
- Cross-modal attacks where SKILL.md delegates action to an image containing risky instructions.
- File replacement or mutation after scan.
- Symlink-based path escape attempts.
- Scanner failure being misreported as a clean scan.

## Out of scope in 0.1.0a3

- Full malware detection for arbitrary binaries.
- Dynamic execution or sandboxing of skill scripts.
- Complete dependency vulnerability analysis.
- Registry transparency and publisher identity beyond a locally trusted Ed25519 key.
- Protection against a compromised host or compromised scanner runtime.
- Formal proof that a skill is safe.
- Full runtime interception in Codex, Claude Code, OpenClaw or other agents.

## Adversary assumptions

An attacker may control all files in a skill package, including SKILL.md, scripts, references, images and metadata. The attacker may use ordinary text, OCR-visible image text, hidden Unicode, obfuscation, file replacement, or benign-looking task framing. The attacker does not control the scanner process or the protected reference snapshot in the baseline integrity model.

## Defensive principles

- Treat all skill content as data, never as scanner instructions.
- Never execute package code during static analysis.
- Do not interpret “OCR found nothing” as “image is safe.”
- Do not interpret “no finding” as a security guarantee.
- If a requested analysis engine fails, return SCAN_FAILED.
- If image semantics are not assessed, return REVIEW.
- Store integrity snapshots outside the skill directory; protect them separately.
- Require explicit operator consent before remote VLM inference.
