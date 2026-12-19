# MMSkillGate

[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

> Independent audit: original 62 tests reproduced; all 474 pinned benchmark package files verified. Current source passes 99 tests. See [audit details](docs/INDEPENDENT_AUDIT.md) and the measured status below.

**Multimodal security auditing and integrity verification for AI Agent Skills.**

MMSkillGate is an early-stage, local-first security tool for Agent Skills packages. It inventories package contents, validates `SKILL.md` metadata, scans text and OCR-extracted image text for high-risk instruction patterns, correlates references to images with risky OCR content, and creates SHA-256 snapshots that can be checked before activation.

> Status: **0.1.1a1**. This release is a working prototype, not a security certification product. A clean result does not prove that a skill is safe.

The public repository includes source, synthetic fixtures and aggregate evidence. Licensed benchmark assets, raw model responses and local environments remain outside Git; see [evidence scope](docs/PUBLIC_RELEASE.md).

## Measured status

A real six-profile evaluation on the fixed 64-package MMSkillRisk panel is complete. With the pinned Qwen3-VL-8B-Instruct backend, **Joint detected 36/36 attacks, with 2 false positives among 25 determinate clean packages and 3 clean unknowns**. Text detected 30/36; Image detected 28/36. Full was worse: 35/36 attacks, 7 clean false positives and 3 unknown packages. Use the Joint profile for semantic triage; do not assume that enabling every stage improves quality.

The original weak-model results, aborted development attempt, Cisco 2.0.14/2.3.3 static and same-model LLM comparisons, raw responses, costs and limitations are retained. This is a small, benchmark-informed evaluation, not a general security guarantee. See [the complete measured report](docs/PHASE2_PLAN_AND_RESULTS.md).

Three predeclared complete-panel Joint repeats on 2026-12-19 matched the original per-package predictions (36 TP, 2 FP, 3 clean unknowns each). Response wording varied; this is repeatability on the same exposed panel, not independent validation. See [repeat evidence](artifacts/phase3-repeat/summary.json).

Current version is **0.1.1a1**, with scan-to-snapshot content binding and independent offline deployment-policy checks. Linux Python 3.10–3.13 tests and Windows install/signature smoke checks passed on GitHub Actions. Experiments retain their original frozen wheels and source hashes. The release closes observed private-key permission and FIFO-blocking defects and keeps generic image-reference advisories as REVIEW, rather than treating them as malicious detections or automatically clearing them. Negative partial-profile results are still REVIEW, not automatic authorization to activate a skill.

## Why this project

Agent Skills package instructions, scripts, references, and assets into a directory that an agent can load on demand. The format is simple and portable, but its resources can create a supply-chain and instruction-injection surface. MMSkillGate focuses on two controls that should be evaluated together:

1. **Multimodal review:** inspect skill text, image OCR, and (when explicitly configured) image-only and text-image joint semantics.
2. **Content integrity:** compare the exact files scanned with the files presented for later activation.

The project is designed to complement—not replace—existing static, dependency, behavioral, and human-review tools.

## Current capabilities (0.1.1a1)

- Safe YAML frontmatter parsing and Agent Skills metadata validation.
- Deterministic file inventory and package root SHA-256; POSIX no-follow reads and post-scan mutation checks.
- Optional Ed25519 signing and verification for detached integrity snapshots.
- Static rules for prompt override, secret exfiltration language, remote-pipe execution, destructive commands, obfuscated execution, hidden Unicode controls, and image-instruction delegation.
- Optional OCR for PNG/JPEG/WebP/BMP/TIFF/GIF assets through Pillow + Tesseract.
- OpenAI-compatible VLM adapter with model discovery, bounded retries, strict response validation, request telemetry, and three separate views: text-only, image-only, and text-image joint analysis.
- Controlled analysis profiles (`rules`, `ocr`, `text-vlm`, `image-vlm`, `joint-vlm`, `full`) for reproducible ablations.
- Static-only MMSkillRisk benchmark adapter for package-level screening; it never executes the benchmark agent harness or skill scripts.
- Fail-closed behavior when a requested VLM analysis fails.
- Separate integrity snapshot and verification commands.
- JSON and SARIF 2.1.0 reports with explicit coverage gaps, including uninspected binary resources, and decisions: `ALLOW`, `REVIEW`, `BLOCK`, `SCAN_FAILED`.

## Install

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate.bat (cmd)
git clone https://github.com/Moliptly/MMSkillGate.git
cd MMSkillGate
python -m pip install -e ".[dev,ocr]"
```

OCR additionally requires the Tesseract executable. The default language setting is `eng+chi_sim`; use `--ocr-languages eng` if Simplified Chinese data is unavailable.

## Quick start

```bash
mmskillgate scan ./my-skill --output scan.json --manifest-out ./my-skill.snapshot.json
mmskillgate scan ./my-skill --format sarif --output scan.sarif
mmskillgate vlm-check
mmskillgate benchmark mmskillrisk --repo-root ../MMSkillRisk --profiles rules ocr --output artifacts/mmskillrisk-static-ablation.json
mmskillgate verify ./my-skill --manifest ./my-skill.snapshot.json
```

A directory with images but without configured VLM semantic analysis is deliberately returned as `REVIEW`, even if OCR found no suspicious text. OCR cannot establish that an image is semantically benign.

### Optional VLM review

No image or skill content is sent to a remote endpoint unless the operator explicitly enables `--vlm` and configures the endpoint.

```bash
export MMSKILLGATE_VLM_BASE_URL="http://127.0.0.1:10016/v1"
export MMSKILLGATE_VLM_MODEL="your-served-vlm-model"
# Optional for authenticated endpoints:
export MMSKILLGATE_VLM_API_KEY="..."

mmskillgate scan ./my-skill --vlm --output scan.json
```

The adapter uses an OpenAI-compatible `/chat/completions` endpoint and sends one text-only assessment plus image-only and joint assessments for each image (up to the configured cap). Run `mmskillgate vlm-check` before scanning to verify `/models`, text inference, and image input. See [`docs/VLM_SETUP.md`](docs/VLM_SETUP.md).

For a new Phase 2 run, use `scripts/run_phase2_remote.sh pilot` with a frozen five-category package selection, then inspect the raw pilot reports. Use `scripts/run_phase2_remote.sh full` only after the pilot succeeds; it scans all 28 clean and 36 compromised packages. This script never executes the benchmark's Agent harness or Skill scripts.

### Exit codes

| Exit code | Decision | Meaning |
|---:|---|---|
| 0 | ALLOW | No finding under the enabled checks; not a security guarantee |
| 1 | REVIEW | Medium findings or incomplete image-semantic coverage |
| 2 | BLOCK | Critical/high finding or integrity mismatch |
| 3 | SCAN_FAILED | Inventory/read/VLM failure; must not be treated as allow |

## Signed integrity snapshots

The optional signing extra adds Ed25519 keys and detached manifest signatures:

```bash
python -m pip install -e ".[signing]"
mmskillgate keygen --private-key ./keys/mmskillgate-private.pem --public-key ./keys/mmskillgate-public.pem
mmskillgate snapshot ./my-skill --output ./trusted.snapshot.json
mmskillgate sign --manifest ./trusted.snapshot.json --private-key ./keys/mmskillgate-private.pem --output ./trusted.signed.json
mmskillgate verify ./my-skill --manifest ./trusted.signed.json --public-key ./keys/mmskillgate-public.pem
```

Set `MMSKILLGATE_SIGNING_KEY_PASSPHRASE` before `keygen` and `sign` to encrypt the private key. Keep private keys outside source control and distribute the public key through a trusted channel.

## Integrity snapshot: important limitation

The snapshot records file paths, sizes, media types, SHA-256 hashes, and a deterministic root hash. It detects changes **only if the reference snapshot is stored and protected separately**. A plain JSON snapshot is not a digital signature and does not authenticate the publisher. Transparency logging and an Agent Runtime loader hook are planned follow-up work.

## Development

```bash
python -m pip install -e ".[dev,ocr]"
pytest
python evals/run_eval.py
python evals/run_synthetic_ablation.py
```

See:

- [`docs/PROJECT_PLAN.md`](docs/PROJECT_PLAN.md) — contest execution and engineering schedule.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — pipeline and component boundaries.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — threat assumptions and non-goals.
- [`docs/OWASP_MAPPING.md`](docs/OWASP_MAPPING.md) — explicit AST10 scope mapping.
- [`docs/COMPETITION_ENTRY_DRAFT.md`](docs/COMPETITION_ENTRY_DRAFT.md) — competition project description draft.
- [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) — March 15 initial-data checklist.
- [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md) — public research and competitor review.
- [`docs/PHASE2_PLAN_AND_RESULTS.md`](docs/PHASE2_PLAN_AND_RESULTS.md) — Phase 2 scope, benchmark protocol and execution status.
- [`docs/VLM_SETUP.md`](docs/VLM_SETUP.md) — local SGLang/vLLM endpoint configuration and validation.
- [`docs/MMSKILLRISK_PROTOCOL.md`](docs/MMSKILLRISK_PROTOCOL.md) — package-level static screening protocol and limits.
- [`docs/COMPETITOR_BASELINE.md`](docs/COMPETITOR_BASELINE.md) — version-pinned Cisco baseline procedure.
- [`scripts/run_phase2_remote.sh`](scripts/run_phase2_remote.sh) — remote Phase 2 execution helper.

## Responsible use

Scan only skill packages you own or are authorized to assess. MMSkillGate does not execute skill scripts, install dependencies, or activate skills. Treat all scan output as advisory and combine it with human review, sandboxing, least privilege, and trusted provenance.
