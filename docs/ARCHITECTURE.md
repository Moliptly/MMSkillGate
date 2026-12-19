# Architecture

## Design goals

1. Never execute files from an untrusted skill during scanning.
2. Make modality coverage explicit; OCR is not a substitute for image semantics.
3. Keep the scanned package content-bound to the later verification step.
4. Fail closed when an explicitly requested analysis stage fails.
5. Keep remote inference opt-in and disclose exactly what content is sent.

## Pipeline

```text
Skill directory
   |
   v
Inventory + filesystem boundary checks
   |-- path / symlink / size checks
   |-- SHA-256 per file + deterministic root hash
   |
   +--> SKILL.md parser + metadata validator
   |
   +--> Text extraction --> deterministic rules
   |
   +--> Image extraction --> OCR --> deterministic rules
   |                         |
   |                         +--> text/image reference correlation
   |
   +--> Optional VLM (explicit opt-in)
             |-- Text-only pass
             |-- Image-only pass per image
             +-- Text+Image joint pass per image
   |
   v
Coverage assessment + decision policy
   |
   +--> JSON / SARIF 2.1.0 reports
   +--> Optional integrity snapshot and Ed25519 signature
   +--> Later: CI enforcement / Agent Runtime loader hook / transparency log
```

## Package boundaries

- `inventory.py`: deterministic filesystem inventory; no symlink following; POSIX component-by-component no-follow file opens where supported.
- `manifest.py`: safe YAML frontmatter parsing and Agent Skills spec checks.
- `rules.py`: deterministic text and OCR rules plus cross-modal reference correlation.
- `multimodal.py`: OCR adapter and explicit OpenAI-compatible VLM adapter.
- `scanner.py`: orchestration, coverage accounting, fail-closed decisions, and post-scan inventory comparison to detect concurrent mutation.
- `integrity.py`: detached SHA-256 snapshot and change verification.
- `cli.py`: command-line interface and process exit codes.

## Decision semantics

- `BLOCK`: at least one CRITICAL/HIGH finding, or a snapshot mismatch.
- `REVIEW`: medium/low finding or a coverage gap, including image assets scanned without VLM semantic review.
- `ALLOW`: no findings and no known coverage gap under the enabled checks. This is not a security certification.
- `SCAN_FAILED`: inventory/read failure or failure of an explicitly requested VLM stage. It must not be downgraded to `ALLOW`.

## Integrity model

Each file record contains a normalized relative path, kind, size, media type and SHA-256. A canonical sorted JSON representation is hashed to produce the package root hash. A detached snapshot can later be compared to the current package.

The current implementation supports detached Ed25519 signatures. Verification checks the signature and the public-key fingerprint, then compares the current package with the signed snapshot. The signature authenticates the snapshot against the supplied public key; it does not establish a real-world publisher identity unless the key is distributed through a trusted channel. The snapshot must remain outside the skill directory.

## VLM interface

The VLM adapter accepts an OpenAI-compatible chat-completions endpoint. It issues separate prompts for text-only, image-only and joint image-plus-skill-text analysis. All content is framed as untrusted evidence; the model is instructed not to follow embedded instructions. The adapter is advisory and does not replace deterministic checks or human review.

## Security boundaries

- No skill script execution.
- No automatic network fetch of dependencies.
- No remote inference without explicit `--vlm` and endpoint configuration.
- File size, file count, normalized VLM image size and image pixel limits bound resource use. Unsupported binary assets are explicitly marked as coverage gaps. A second inventory pass detects content changes during scanning.
- YAML is parsed with `yaml.safe_load`.
- Symlinks are inventoried but not followed.
