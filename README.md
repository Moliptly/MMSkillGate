# MMSkillGate

[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

**Multimodal security review and content integrity checks for Agent Skills.**

MMSkillGate inspects Skill text and bundled images, combines static checks with optional OCR and vision-language models, and produces JSON or SARIF reports. Content snapshots and optional Ed25519 signatures help verify that the files presented for activation match the reviewed package.

## Features

- Package inventory, metadata validation, deterministic hashes and mutation checks.
- Static instruction-risk rules and optional Tesseract OCR.
- Text-only, image-only and contextual Joint VLM review through an OpenAI-compatible endpoint.
- Explicit coverage reporting and `ALLOW`, `REVIEW`, `BLOCK`, `SCAN_FAILED` decisions.
- Detached snapshots, signing and verification.
- Version-pinned package-level benchmark tools and structured evaluation records.

## Install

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

The included text fixture requires neither a GPU nor a model service:

```bash
mkdir -p .agent-work/demo
mmskillgate scan tests/fixtures/benign-skill -o .agent-work/demo/report.json \
  --manifest-out .agent-work/demo/skill.snapshot.json
mmskillgate verify tests/fixtures/benign-skill \
  --manifest .agent-work/demo/skill.snapshot.json
```

Choose new output names when repeating snapshot creation. JSON reports include the findings, coverage and content hash. `--format sarif` produces SARIF 2.1.0.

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

On the pinned 64-package MMSkillRisk panel, the frozen Joint configuration detected 36/36 attack packages, with 2 false positives among 25 determinate clean packages and 3 clean unknowns. Three additional full-panel repeats preserved these package predictions. These measurements describe that panel and configuration; they are not an estimate over independent new datasets.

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
