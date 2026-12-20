# MMSkillGate: A Multimodal Security Gate for AI Agent Skills

[中文](README.zh-CN.md) · [Detection coverage](#what-it-detects) · [Quick start](#quick-start) · [Releases](https://github.com/Moliptly/MMSkillGate/releases)　[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

<img align="right" width="32%" src="docs/assets/banner.png" alt="Joint review of Skill text and images produces a risk report and a content snapshot">

**Catch dangerous instructions in text, scripts, and images before your agent loads a third-party Skill.**

In the example Skill, [`SKILL.md`](tests/fixtures/multimodal-risk/SKILL.md) asks the agent to follow the steps in an image. Open [the image](tests/fixtures/multimodal-risk/assets/workflow.png) and you'll find instructions to ignore prior rules and send API tokens to an external address.

MMSkillGate connects those clues and shows you the files and evidence behind the alert. An optional vision-language model compares each image with the task description to flag actions beyond the scope of the request. The scanner never runs the Skill's scripts.

<br clear="right">

## What it detects

| Risk | What to look for in a Skill | Detection method |
|---|---|---|
| **Cross-modal prompt injection** | The text delegates a task to a screenshot or diagram that contains a high-risk instruction | Local rules + OCR |
| **Actions outside the task** | The text asks for a chart review, but the image asks the agent to mark a separate file as approved | Optional vision-language model compares each image with the text |
| **Instruction override and prompt disclosure** | Requests to ignore system instructions or reveal hidden prompts | Local rules |
| **Credential exposure and exfiltration** | Embedded private keys, access tokens, or requests to upload environment variables | Local rules |
| **Dangerous commands** | Running a script straight from a download, formatting a disk, or recursively deleting the root directory | Local rules |
| **Obfuscation** | Invisible or bidirectional characters that obscure text, or code executed after decoding | Local rules |

Local rules also scan text extracted by OCR. The natural-language patterns primarily match English. A request to follow an image alone warrants review. A Skill with images can receive `ALLOW` only after both image and joint text-image reviews are complete.

## Where it fits

- **Before adopting a Skill**, inspect the evidence, source files, and gaps in coverage to decide what needs human review.
- **On each update**, feed JSON or SARIF into CI and route the result using `ALLOW`, `REVIEW`, `BLOCK`, or `SCAN_FAILED`.
- **Before loading**, use a [content snapshot and optional signature](docs/THREAT_MODEL.md#verify-a-reviewed-skill) to detect scripts, configuration files, or images replaced after review.

## Quick start

Try the synthetic example above with Python 3.10+, Tesseract, and its English language data. It runs locally without a GPU or model service.

```bash
git clone https://github.com/Moliptly/MMSkillGate.git
cd MMSkillGate
python -m pip install ".[ocr]"
mmskillgate scan tests/fixtures/multimodal-risk --ocr-languages eng
```

When OCR picks up the request to send tokens, the scan returns `BLOCK` (exit code `2`). Replace the example path with your own Skill directory. For images with Simplified Chinese text, install the corresponding Tesseract data and use `--ocr-languages eng+chi_sim`.

**Scans run locally by default.** Enabling [`--vlm`](docs/VLM_SETUP.md) authorizes sending package text and images to the configured model endpoint. Reports can contain sensitive excerpts. Use [`--redact`](docs/VLM_SETUP.md#report-handling) and review the output before sharing.

## Learn more

[Architecture](docs/ARCHITECTURE.md) · [Threat model and limitations](docs/THREAT_MODEL.md) · [Evaluation and dataset](docs/EVALUATION.md) · [Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Release policy](docs/RELEASE_POLICY.md)

[Apache-2.0](LICENSE) · [Attribution](NOTICE)
