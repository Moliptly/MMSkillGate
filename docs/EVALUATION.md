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

Cisco comparisons use pinned official CLI versions on the same panel and a common MEDIUM+ positive threshold. LLM mode uses the same Dense 8B weights with Cisco's native output budget and policy; the 64K run addresses context-capacity failures from the 32K run. These are specified configurations, not an assertion of the best possible configuration of each scanner.

## Repeatability and interpretation

Three further full-panel Joint runs on 2026-12-19 each produced 36 TP, 2 FP and 3 clean unknowns, matching the reference package predictions. The image payloads matched while response wording varied. This is repeatability on the same development-exposed panel, not independent validation or a population guarantee. Development and model selection saw earlier results; sample confidence intervals do not include that selection or all runtime variation.

[Structured records](../artifacts/benchmarks/mmskillrisk.json) provide package labels, decisions and denominators for all methods and repeats without original images or model replies. They support recomputing the reported confusion matrices. Original records remain archived separately; the structured file is not a replacement for response-level provenance.

## Reproduce a new run

Obtain the upstream dataset under its NOTICE and individual licenses, detach at the stated revision, and install Tesseract eng+chi_sim. Configure an approved endpoint, then run:

```bash
python evals/run_phase2.py --repo-root .agent-work/MMSkillRisk \
  --profiles rules ocr text-vlm image-vlm joint-vlm full --vlm \
  --output-dir .agent-work/runs/evaluation
```

The runner refuses an existing run directory and saves model identity, source hashes, limits and per-package reports. Use a new directory for each repeat and retain failed responses. Running current source records its current version; do not relabel new output as the historical a7 run. Dataset assets and weights are obtained separately and are not redistributed here.
