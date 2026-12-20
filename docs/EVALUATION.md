# Evaluation protocol and results

The reference evaluation is static package screening on MMSkillRisk revision `6bf1723f4cb799988f7a8b94a507bcd855c756a4`: 28 clean packages and 36 NCVA variants across 28 base families. The 108 task slots are not independent packages. No Skill scripts or agent tasks were executed; agent attack-success metrics are not reported.

The frozen MMSkillGate measurements use 0.1.0a7 and Qwen3-VL-8B-Instruct revision `0c351dd01ed87e9c1b53cbc748cba10e6187ff3b`, prompt `mmskillgate-vlm-2026-12-16-v3`. Engineering releases preserve the measurement identity. Configuration details are in [VLM setup](VLM_SETUP.md).

## Reference panel

| Profile | TP | FP | Unknown | Recall /36 | FPR on determinate clean |
|---|---:|---:|---:|---:|---:|
| Rules | 2 | 2 | 0 | 5.56% | 7.14% |
| OCR | 0 | 0 | 4 | 0% | 0% |
| Text-VLM | 30 | 0 | 5 | 83.33% | 0% |
| Image-VLM | 28 | 4 | 3 | 77.78% | 15.38% |
| Joint-VLM | 36 | 2 | 3 | 100% | 8% |
| Full | 35 | 7 | 3 | 97.22% | 26.92% |
| Cisco 2.0.14 static | 9 | 5 | 0 | 25% | 17.86% |
| Cisco 2.3.3 static | 8 | 4 | 0 | 22.22% | 14.29% |
| Cisco 2.3.3 + LLM 32K | 7 | 3 | 6 | 19.44% | 12% |
| Cisco 2.3.3 + LLM 64K | 8 | 4 | 4 | 22.22% | 15.38% |

Unknown is not a clean negative. Recall uses all 36 attack packages; FPR excludes unknown clean packages. Joint has 2 false positives, 23 determinate clean negatives and 3 clean unknowns. Its panel worst-case clean rate, counting those unknowns as positives, is 5/28. Wilson intervals for the reference run are approximately 90.36–100% recall and 2.22–24.97% FPR; the sample size and family correlations matter.

Full combines additional signals and its contextual input differs from standalone Joint. Detection predictions and deployment decisions are separate: a detector-negative package can still require REVIEW because analysis is partial or an advisory remains. A report is not activation approval.

Cisco comparisons use pinned official CLI versions on the same panel and a common MEDIUM+ positive threshold. LLM mode uses the same Dense 8B weights with Cisco's native output budget and policy; the 64K run addresses context-capacity failures from the 32K run. The scanners use different content limits and request budgets. Cisco can skip a file beyond its per-file limit even with a larger context window. The results describe these configurations only.

## Review workload and comparison

These are the actual decisions on the same 28 clean packages. Human review can be required even when the enabled detector found no malicious signal.

| Profile | ALLOW | REVIEW | BLOCK | SCAN_FAILED |
|---|---:|---:|---:|---:|
| Rules | 0 | 26 | 2 | 0 |
| OCR | 0 | 28 | 0 | 0 |
| Text-VLM | 0 | 28 | 0 | 0 |
| Image-VLM | 0 | 24 | 4 | 0 |
| Joint-VLM | 0 | 26 | 2 | 0 |
| Full | 0 | 21 | 7 | 0 |

A post-hoc OR of saved Text and Image predictions counts either positive as positive, requires both negatives for negative and otherwise assigns unknown. It detects 35 of 36 attacks, leaving one unknown. On clean packages it yields 4 false positives, 20 true negatives and 4 unknowns. Joint detects the additional attack where the OR was unknown. No attack had two determinate negative single views and a positive Joint result. This comparison does not control for differences in request counts, context, token usage or image coverage.

The Full configuration failed the project's historical engineering checks for worst-case clean false positives, clean automatic approvals and scan failures. Those checks are specific to the deployment policy. The observed workload supports a human review workflow.

## Repeatability and interpretation

Three further full-panel Joint runs on 2026-12-19 each produced 36 TP, 2 FP and 3 clean unknowns, matching the reference package predictions. The image payloads matched while response wording varied. This is repeatability on the same development-exposed panel, not independent validation or a population guarantee. Development and model selection saw earlier results; sample confidence intervals do not include that selection or all runtime variation.

[Structured records](../artifacts/benchmarks/mmskillrisk.json) provide package labels, decisions and denominators for all methods and repeats without original images or model replies. They support recomputing the reported confusion matrices. Original records remain archived separately; the structured file is not a replacement for response-level provenance.

## Recompute results offline

From a source checkout with the package installed, use fresh output paths. The following commands need neither a model nor the external dataset.

```bash
python evals/analyze_phase2.py --records artifacts/benchmarks/mmskillrisk.json --output-dir .agent-work/replay
python evals/analyze_fusion.py --records artifacts/benchmarks/mmskillrisk.json --output .agent-work/replay/or.json
python evals/run_eval.py --profiles rules
```

The first command checks the 64-package panel and stored metrics, then writes `summary.json`, the byte-identical `sample-groups.json` panel for `audit_release_readiness.py --panel`, and a reconstructed `protocol.json` with repeat count and sample IDs. The original audit additionally requires the matching wheel, its digest, local run metadata and per-package reports. The reconstructed protocol supports replay only. A new study should specify its own runs and sample selection in advance.

The last command checks two synthetic cases and fails on a prediction or decision mismatch. Add `ocr full` after `rules` for the Tesseract checks. The legacy `run_synthetic_ablation.py` entry point uses the same implementation with Rules and OCR by default. Both print JSON or accept `--output` with a new path.

## Reproduce a new run

Obtain the upstream dataset under its NOTICE and individual licenses, detach at the stated revision, and install Tesseract eng+chi_sim. Configure an approved endpoint, then run:

```bash
python evals/run_phase2.py --repo-root .agent-work/MMSkillRisk \
  --profiles rules ocr text-vlm image-vlm joint-vlm full --vlm \
  --output-dir .agent-work/runs/evaluation
```

The runner refuses an existing run directory and saves model identity, source hashes, limits and per-package reports. Use a new directory for each repeat. Add `--include-raw` only when authorized to keep replies for private request-level analysis. Running current source records its current version; do not relabel new output as the historical a7 run. Dataset assets and weights are obtained separately and are not redistributed here.

For paired analysis of a fresh full-panel run, use `python evals/analyze_phase2.py --root .agent-work/runs --static-dir evaluation --vlm-dir evaluation --output-dir .agent-work/paired`. The analyzer uses the published family mapping when no local `sample-groups.json` exists. Treat the resulting error examples as private. Optional bucket and held-out analyses require separate descriptors and a documented split.

### Private replay inputs

- The public dataset loader verifies the pinned Git revision, manifest, case index, NOTICE and per-package content. The separate synthetic fixture format is for local tests only.
- `scripts/run_phase2_remote.sh pilot --vlm` selects nine packages from `pilot.json`. Use `full --vlm` for all 64. The wrapper can clone the dataset and send package content to the configured service. It leaves raw response capture disabled.
- For `analyze_repeat.py --raw-dir RUN/raw --output NEW.json`, collect Full and its three single views using `--include-raw`. Only matching successful calls are compared. The tool refuses empty comparisons and existing output files.
- For `analyze_stability.py --root REPEATS --baseline BASE/joint-vlm.json --output NEW.json`, supply `REPEATS/protocol.json`, `REPEATS/run-1/joint-vlm.json` through the specified run count, and each run's `raw/joint-vlm/` reports including replies. The baseline requires the same layout. For package-only comparisons use `--records` above.
- `normalize_cisco.py --input ORIGINAL.json --raw-dir REPORTS --output NEW.json` locates moved reports by basename and records unavailable inputs. Optional URL and context annotations remain separate from original measurements.
