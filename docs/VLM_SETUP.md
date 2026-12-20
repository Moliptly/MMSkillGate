# VLM setup and data handling

MMSkillGate accepts an OpenAI-compatible endpoint with `GET /models` and `POST /chat/completions`. Model responses are validated as structured assessments. Local images are normalized and sent as data URLs; the model server is not asked to fetch external image URLs.

## Configure the endpoint

```bash
export MMSKILLGATE_VLM_BASE_URL="http://127.0.0.1:8000/v1"
export MMSKILLGATE_VLM_MODEL="your-served-vision-model"
export MMSKILLGATE_VLM_TIMEOUT=180
export MMSKILLGATE_VLM_RETRIES=0
# When authentication is required:
# export MMSKILLGATE_VLM_API_KEY="..."
mmskillgate vlm-check
```

`vlm-check` explicitly performs discovery, a text probe and a generated-image probe. It sends no Skill package. Model discovery and protocol connectivity are separate from validation of model quality.

## Authorize package analysis

```bash
mmskillgate scan ./my-skill --vlm --analysis-profile joint-vlm \
  --max-images-for-vlm 16 -o .agent-work/joint-report.json
mmskillgate benchmark mmskillrisk --repo-root .agent-work/MMSkillRisk \
  --profiles text-vlm image-vlm joint-vlm full --vlm \
  --max-images-for-vlm 16 -o .agent-work/benchmark.json
```

`scan` and `benchmark` require `--vlm` before package model analysis. Benchmark model profiles without that flag are rejected before a client is loaded. Rules/OCR profiles do not call the model. `evals/run_phase2.py` also requires `--vlm` for model profiles; Python callers explicitly invoke the configured client.

Package text and images may contain confidential data. Use an approved local or remote endpoint and its applicable retention policy. The report includes the model ID, prompt version, input limits and request telemetry. Invalid or truncated responses are not converted into safe outcomes.

## Report handling

Text sent to the model can include configuration files such as `.env` and `.properties` as well as SKILL.md. Check the package for sensitive material before authorizing transfer. Report export options affect local output only.

| Intended use | Command or API | Contents |
|---|---|---|
| Local triage | `scan`, `report.to_dict()`, `report_to_sarif(report)` | Evidence, file names, errors, model summaries and request metrics. Raw reply bodies are omitted for successful and failed calls. |
| Sharing after review | `scan --redact`, `report.to_dict(redact=True)`, `report_to_sarif(report, redact=True)` | Decision, scanner version, content fingerprint, rule identifiers and limited coverage. The hash can identify a known package. |
| Private evidence | `scan --include-raw -o private.json`, `report.to_dict(include_raw=True)` | Detailed JSON including available provider replies. Choose a new output file in a private directory. Without `-o`, the raw JSON goes to standard output. |

The in-memory report and client metadata can retain full replies. Use the export methods instead of serializing these objects directly. `--redact` cannot be combined with `--include-raw`. Snapshots created with `--manifest-out` are separate files and retain their file lists and creation paths. Benchmark summaries, error logs, probe results and shell output are private diagnostics. The evaluation runner takes a separate `--include-raw` opt-in for request-level replay.

## Analysis views and limits

Text uses package text; Image uses a single image; Joint combines the text with the current image. Full includes the configured static/OCR and model stages, with untrusted OCR evidence in its contextual pass. Choose the profile for the review task; each image is assessed separately.

The pinned evaluation used Qwen3-VL-8B-Instruct revision `0c351dd01ed87e9c1b53cbc748cba10e6187ff3b`, vLLM 0.11.0, Transformers 4.57.1 and BF16. Its service used a 32768-token window, at most four concurrent requests and a 3211264-pixel server-side image bound. Client limits were 30000 text characters, 900 output tokens and 16 images per package. See [evaluation](EVALUATION.md) for the scope of those measurements.

A model service is operated separately from this package. When using shared GPU infrastructure, check process and memory use before launching and select a completely idle device; wait if none is available. Do not stop unrelated processes. An HTTP probe does not establish that the model reads arbitrary images correctly.
