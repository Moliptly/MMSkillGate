# Live VLM setup and validation

> 2026-12-16 独立接手更新：原版 62 项测试已复现，固定 MMSkillRisk 的 474 个包文件已通过校验；实验口径修复及真实运行记录见 [独立审计](INDEPENDENT_AUDIT.md)。本文其余阶段状态保留为交接时记录，当前结论以新实验报告为准。

MMSkillGate uses an OpenAI-compatible Chat Completions endpoint. The adapter sends local image bytes as a base64 `data:image/png` URL; it does not ask the model server to fetch an arbitrary URL. For `scan`, `--vlm` is required even with a VLM-only profile. The `benchmark` command automatically loads the configured VLM for VLM profiles. `vlm-check` explicitly authorizes its synthetic probe requests.

## Supported endpoint contract

The endpoint should provide:

- `GET <base_url>/models` returning an OpenAI-style `{ "data": [{"id": "..."}] }` object;
- `POST <base_url>/chat/completions` accepting `messages[].content` with text and `image_url` parts;
- a response containing `choices[0].message.content` with a JSON object matching the MMSkillGate assessment schema.

SGLang documents an OpenAI-compatible vision endpoint and demonstrates image inputs using `image_url` content parts. See the [SGLang Vision API guide](https://sgl-project.github.io/basic_usage/openai_api_vision.html) and [multimodal model support](https://sgl-project.github.io/supported_models/text_generation/multimodal_language_models.html).

## Configure a local SGLang or vLLM server

Use the model identifier returned by `/v1/models` (or the exact `served_model_name` configured by the server):

```bash
export MMSKILLGATE_VLM_BASE_URL="http://127.0.0.1:30000/v1"
export MMSKILLGATE_VLM_MODEL="your-served-vision-model"
export MMSKILLGATE_VLM_TIMEOUT="180"
export MMSKILLGATE_VLM_RETRIES="1"
export MMSKILLGATE_VLM_MAX_TEXT_CHARS="30000"
export MMSKILLGATE_VLM_MAX_IMAGE_PIXELS="40000000"
export MMSKILLGATE_VLM_MAX_IMAGE_BYTES="16777216"
# Optional, if the endpoint requires authentication:
export MMSKILLGATE_VLM_API_KEY="your-local-api-key"
```

For an SGLang server, the base URL normally ends in `/v1`. The adapter appends `/chat/completions` and queries `/models`. For a private server, bind to a trusted interface, use a firewall or authenticated reverse proxy, and do not expose an unauthenticated inference endpoint to the public internet.

## Validate before sending a real Skill

Run:

```bash
mmskillgate vlm-check
```

The command performs model discovery, a harmless text probe and a generated 32×32 image probe. It reports model ID, request latency and token usage when returned by the server. It does not send any Skill package contents.

For a text-only connectivity check:

```bash
mmskillgate vlm-check --skip-vision
```

## Run the three views separately

```bash
mmskillgate scan ./skill --vlm --analysis-profile text-vlm -o text-vlm.json
mmskillgate scan ./skill --vlm --analysis-profile image-vlm -o image-vlm.json
mmskillgate scan ./skill --vlm --analysis-profile joint-vlm -o joint-vlm.json
mmskillgate scan ./skill --vlm --analysis-profile full -o full.json
```

`image-vlm` and `joint-vlm` are intentionally partial ablations and should normally return `REVIEW` when other required views are omitted. The integrated `full` policy had more false positives than Joint in the measured run; select it only with that limitation understood. A VLM's `safe` verdict is not a security certification.

## Privacy and operational limits

- Remote inference is opt-in. The scanner never silently uploads Skill text or images.
- Images are EXIF-normalized, converted to PNG and bounded by pixel and byte limits. Animated or multi-frame images are not silently reduced to their first frame; they produce a coverage failure until frame-by-frame analysis is implemented.
- Text context is bounded; truncation is surfaced as a coverage finding.
- HTTP 408/425/429/5xx and transient transport failures receive bounded retries. Other HTTP errors fail immediately.
- Invalid JSON or invalid response fields fail the requested scan; they are not converted to `safe`.
- The adapter does not request hidden chain-of-thought. It requests a verdict, confidence, risk categories, short evidence and a concise summary.
- The VLM is an advisory semantic layer. Deterministic findings, package integrity and human review remain separate controls.

## Current execution status

The real Qwen2.5-VL-7B-Instruct endpoint passed nonblank image reading and completed Text/Image/Joint/Full on all 64 pinned packages. Raw responses and actual quality results are in `artifacts/phase2/`; see [the measured report](PHASE2_PLAN_AND_RESULTS.md). Protocol tests against a deterministic HTTP stub remain separate from these real runs.

An additional Qwen3-VL-30B-A3B-Instruct backend exposed visual OCR control failures and has not been accepted as benchmark-quality evidence. Same-weight Transformers reference controls also failed and are retained separately; the root cause is unresolved and cannot be assigned exclusively to vLLM. A successful HTTP response or model discovery is not enough to validate visual quality.

The independent audit uses Prompt v3: an explicit trusted system policy separates auditing authority from the untrusted Skill evidence. The exact policy and its hash are frozen in `artifacts/phase2/protocol-v3.json`. The original v2 pilot remains available as a failed quality result.

## Recommended tested semantic backend

Qwen3-VL-8B-Instruct revision `0c351dd01ed87e9c1b53cbc748cba10e6187ff3b` completed all 64 packages after the frozen five-category Pilot. Its Joint profile outperformed either standalone view on this panel; Full had more false positives. Neutral random-code controls still had character omissions, so do not infer universal OCR reliability. The 30B-A3B attempt was a separate failed preflight, not this backend.

```bash
export MMSKILLGATE_VLM_BASE_URL=http://127.0.0.1:18162/v1
export MMSKILLGATE_VLM_MODEL=Qwen3-VL-8B-Instruct
mmskillgate vlm-check
mmskillgate scan ./my-skill --vlm --analysis-profile joint-vlm --max-images-for-vlm 16 -o report.json
```

A negative Joint-only scan remains REVIEW because other views were intentionally omitted. Detector metrics are not permission to activate a package. Source/data hashes, context limits and exact server flags are in the reproduction record.
