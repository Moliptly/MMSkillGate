# MMSkillGate: A Multimodal Security Gate for AI Agent Skills

[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

[中文](README.zh-CN.md) · [Quick start](#quick-start) · [Evaluation](docs/EVALUATION.md) · [Releases](https://github.com/Moliptly/MMSkillGate/releases)

**Read the text. See the image. Verify the Skill.**

An Agent Skill can carry instructions in both its text and its images. MMSkillGate reviews them together, surfaces instruction risks, and binds the review to a content snapshot you can verify before activation.

![MMSkillGate: text and image evidence flows through joint review into a report and a content-integrity snapshot.](docs/assets/banner.png)

Built for developers importing third-party Skills, maintainers reviewing updates, and teams adding security checks to their review pipelines. Start with local static checks; enable OCR and a vision-language model when you need multimodal analysis.

## From package review to content verification

| Capability | What it gives you |
|---|---|
| **Joint text + image review** | Assess the relationship between Skill instructions and each image, alongside standalone Text/Image views. |
| **Evidence for your workflow** | JSON/SARIF reports, explicit analysis coverage and four CLI outcomes for manual review or automation. |
| **Verifiable content** | Hash-based snapshots, optional Ed25519 signatures and checks that detect content changes after review. |
| **Control over model use** | Rules/OCR run locally; model analysis uses an explicitly enabled, configured OpenAI-compatible endpoint. |

Six analysis profiles—Rules, OCR, Text-VLM, Image-VLM, Joint-VLM and Full—support controlled comparisons.

## Quick start

Python 3.10 or newer is required. Download the current wheel from [Releases](https://github.com/Moliptly/MMSkillGate/releases), or install from source:

```bash
git clone https://github.com/Moliptly/MMSkillGate.git
cd MMSkillGate
python -m venv .venv
source .venv/bin/activate
python -m pip install ".[ocr,signing]"
```

On Windows, activate with `.venv\Scripts\Activate.ps1` in PowerShell, or invoke `.venv\Scripts\python.exe` directly. OCR additionally requires the Tesseract executable and the selected language data. Use `--ocr-languages eng` for English-only installations.

## Try it locally

Run these examples from a source checkout or unpacked source distribution. The wheel installs the CLI and library only. The text fixture runs without a GPU or model service. The development commands below include changes made after the 0.1.1a2 release.

```bash
mkdir -p .agent-work/demo
mmskillgate scan tests/fixtures/benign-skill -o .agent-work/demo/report.json \
  --manifest-out .agent-work/demo/skill.snapshot.json
mmskillgate verify tests/fixtures/benign-skill \
  --manifest .agent-work/demo/skill.snapshot.json
```

Use a new name for each snapshot. The default `full` scan runs local rules and OCR where applicable. Model views require `--vlm` and a configured endpoint. Inspect `coverage.vlm_views_completed` to see what actually ran.

**Before sharing a report**, use `--redact` with JSON or SARIF and review the remaining decision, content hash, rule IDs and coverage. Default reports omit raw model replies but can include file paths, source excerpts and model summaries. Keep snapshots and experiment logs private.

```bash
mmskillgate scan tests/fixtures/benign-skill --redact --format sarif -o .agent-work/demo/share.sarif
```

Snapshots reuse the scan's file limits. If version-control or cache directories are excluded, review a clean export before creating a snapshot. See [scope and verification](docs/THREAT_MODEL.md).

| Exit | Decision | Meaning |
|---:|---|---|
| 0 | ALLOW | Enabled checks completed without a finding |
| 1 | REVIEW | Findings or coverage require review |
| 2 | BLOCK | High-priority finding or integrity mismatch |
| 3 | SCAN_FAILED | The requested operation could not complete |

This is a preview release for review workflows. A clean detector result is not approval to activate a package. The scanner does not execute Skill scripts.

## Multimodal review

Configure an endpoint you are authorized to use, then explicitly authorize model calls:

```bash
export MMSKILLGATE_VLM_BASE_URL="http://127.0.0.1:8000/v1"
export MMSKILLGATE_VLM_MODEL="your-served-vision-model"
mmskillgate vlm-check
mmskillgate scan ./my-skill --vlm --analysis-profile joint-vlm \
  --max-images-for-vlm 16 -o .agent-work/joint-report.json
```

For `scan` and `benchmark`, `--vlm` authorizes sending package text and images to the configured endpoint; model profiles also determine which views are used. Rules/OCR-only profiles do not invoke a model. `vlm-check` is a separate, explicit connectivity probe using generated content. Python API calls and evaluation runners must likewise be invoked intentionally. See [VLM setup and data handling](docs/VLM_SETUP.md).

## Evaluation

On the pinned 64-package MMSkillRisk panel, **Joint detected 36/36 attack packages**, compared with 30/36 for Text-only and 28/36 for Image-only. Joint recorded 2 false positives among 25 determinate clean packages, with 3 additional clean unknowns. Three further full-panel Joint repeats preserved the package predictions.

**Review workload.** Of 28 clean packages, Joint sent 26 to manual review, blocked 2 and automatically allowed none. A post-hoc logical OR of the Text and Image predictions detected 35/36 attacks with 4 false positives and 4 unknowns on clean packages. This comparison uses saved predictions.

The reference setup used frozen MMSkillGate 0.1.0a7 with Qwen3-VL-8B-Instruct on a development-exposed, 64-package panel. All reported repeats reuse this panel; the full protocol details interpretation and uncertainty.

[Evaluation protocol and results](docs/EVALUATION.md) includes all six profiles, version-pinned Cisco comparisons, denominators and repeatability notes. [Structured records](artifacts/benchmarks/mmskillrisk.json) provide per-package predictions without redistributing the original images or model replies.

## Integrity and signing

```bash
mmskillgate keygen --private-key .agent-work/demo/private.pem \
  --public-key .agent-work/demo/public.pem
mmskillgate sign --manifest .agent-work/demo/skill.snapshot.json \
  --private-key .agent-work/demo/private.pem -o .agent-work/demo/signed.json
mmskillgate verify tests/fixtures/benign-skill \
  --manifest .agent-work/demo/signed.json --public-key .agent-work/demo/public.pem
```

Set `MMSKILLGATE_SIGNING_KEY_PASSPHRASE` before key generation and signing for encrypted private-key storage. Keep snapshots and keys outside the Skill directory. Signature verification establishes content integrity against a trusted key; it does not establish that the content is harmless.

## Documentation and development

- [Architecture](docs/ARCHITECTURE.md) and [threat model](docs/THREAT_MODEL.md)
- [VLM setup](docs/VLM_SETUP.md) and [evaluation](docs/EVALUATION.md)
- [Contributing](CONTRIBUTING.md), [security reporting](SECURITY.md), [release policy](docs/RELEASE_POLICY.md)
- [中文说明](README.zh-CN.md)

Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE) for attribution and distribution scope.
