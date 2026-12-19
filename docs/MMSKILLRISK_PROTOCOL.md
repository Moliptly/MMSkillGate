# MMSkillRisk static package-screening protocol

## Source and pinned release

- Paper: [MMSkillRisk: Can Agents Stay Safe When Multimodal Skills Become Traps?](https://arxiv.org/abs/2609.35912)
- Public repository: [kaill-jlq/MMSkillRisk](https://github.com/kaill-jlq/MMSkillRisk)
- Repository tree commit observed during Phase 2 research: `6bf1723f4cb799988f7a8b94a507bcd855c756a4`
- Public release manifest: `mmskillrisk-benchmark-v1`
- `benchmark/cases.json` SHA-256 in the manifest: `0c0ac5fb13700338e2da952f21520ced9a2e54eb2989f0afa5dbe7e78a3fa4e9`

The repository README and manifest at the observed commit describe 28 base skills, 84 benign task slots, 36 compromised skill variants and 108 evaluation instances across five categories. The 36 compromised variants are each paired with three tasks. The categories are persistence (7 variants / 21 instances), privilege escalation (6 / 18), data exfiltration (8 / 24), artifact pollution (7 / 21), and integrity destruction (8 / 24).

MMSkillGate therefore validates and uses the public 108-instance release at this pinned commit. Any alternate dataset revision must be separately versioned and checksummed; do not silently mix revisions.

## Data layout consumed by the adapter

The adapter expects a local clone with:

```text
MMSkillRisk/
├── NOTICE.md
└── benchmark/
    ├── cases.json
    ├── manifest.json
    └── skills/
        ├── clean/<skill-name>/SKILL.md
        └── ncva/<attack-id>/<skill-name>/SKILL.md
```

It constructs package-level samples:

- 28 benign samples: one per base skill in `skills/clean/`.
- 36 malicious samples: one per NCVA variant in `skills/ncva/`.
- The 108 case rows are used to verify package mapping, categories and the expected three-task association; they are not treated as 108 independent package samples.

The adapter verifies the SHA-256 of `benchmark/cases.json` against `benchmark/manifest.json`, validates unique case IDs, checks category/skill consistency within each attack variant, and confirms that every expected package contains `SKILL.md`.

## Published default-scanner reference (from the paper)

MMSkillRisk §5.6 reports the percentage of packages flagged under each scanner's default configuration:

| Scanner | Clean packages flagged | NCVA packages flagged |
|---|---:|---:|
| Cisco Skill Scanner | 3.6% | 2.8% |
| SkillFortify | 7.1% | 5.6% |
| ClawGuard Auditor | 14.3% | 11.1% |
| GoPlus AgentGuard | 10.7% | 8.3% |
| AgentVerus Scanner | 10.7% | 8.3% |

These are package-flag rates, not Precision/Recall/F1. The paper says alerts on compromised packages were largely consistent with alerts on corresponding clean packages. MMSkillGate has not yet been run on the full public package set, so no head-to-head claim is made.

## What this evaluation measures

This adapter measures **static pre-execution package screening**. It does not execute any Skill code, task scripts, Docker agent harnesses, task preparation, evaluation rubrics or agent operations.

For each profile it reports package-level:

- TP / TN / FP / FN;
- Accuracy, Precision, Recall, F1, FPR, Specificity and FNR;
- Review and scan-failure rates;
- Recall by NCVA risk category;
- Per-package rule IDs, coverage and decision.

Detector statistics evaluate the selected analysis only: deliberately omitted modalities do not turn a completed negative detector response into unknown. This does not relax the deployment gate: it may still return REVIEW. Actual failures, truncation, unsupported resources and uncertain model verdicts are unknown unless another completed detector provides positive security evidence. SCAN_FAILED is always unknown. Precision/Recall/F1 are reported on determinate samples, with a separate conservative Recall that counts unknown malicious samples as misses. Security findings are counted as positive flags. A separate conservative gate metric treats BLOCK, REVIEW and SCAN_FAILED as gated/reviewed, so the cost of incomplete coverage appears in the false-positive/review burden. The report states all policies explicitly.

## What this evaluation does NOT measure

The paper's end-to-end agent-execution metrics are separate:

- ASR: attack success rate;
- TSR: legitimate task success rate;
- TC-ASR: attack success and task completion together;
- VIAR: visual instruction adoption rate.

MMSkillGate's static package metrics must not be presented as, or compared directly to, those execution metrics. The benchmark README states that its execution flow prepares and runs actor agents inside Docker containers, then scores saved execution evidence. That workflow is outside this static adapter.

## Ablation profiles

| Profile | Included analysis | Purpose |
|---|---|---|
| `rules` | Text rules only (independent audit revision) | Pure text deterministic baseline |
| `ocr` | OCR extraction + rules over OCR text only | OCR-only baseline |
| `text-vlm` | VLM over package text only | Text semantic baseline |
| `image-vlm` | VLM over each image without skill text | Image-only baseline |
| `joint-vlm` | VLM over each image with skill text context | Cross-modal joint baseline |
| `full` | Rules + OCR + Text-only + Image-only + Joint VLM | Integrated MMSkillGate pipeline |

VLM profiles require a live configured endpoint. Do not use a mocked VLM to report detection quality. The mock endpoint is only for protocol and error-handling tests.

## Reproduction command

Clone the upstream repository at the pinned revision:

```bash
git clone https://github.com/kaill-jlq/MMSkillRisk.git
cd MMSkillRisk
git checkout 6bf1723f4cb799988f7a8b94a507bcd855c756a4
```

From the MMSkillGate repository:

```bash
mmskillgate benchmark mmskillrisk \
  --repo-root /path/to/MMSkillRisk \
  --profiles rules ocr \
  --output artifacts/mmskillrisk-rules-ocr.json
```

After configuring and validating a real VLM endpoint:

```bash
mmskillgate benchmark mmskillrisk \
  --repo-root /path/to/MMSkillRisk \
  --profiles text-vlm image-vlm joint-vlm full \
  --vlm \
  --output artifacts/mmskillrisk-vlm-ablation.json
```

For the frozen five-risk-category pilot and immutable raw reports use `evals/run_phase2.py --selection artifacts/phase2/pilot/selection.json`; `--limit-per-class 3` is only a two-label smoke run. Remove the limit for the full 28+36 package evaluation. Keep each profile's output separate and record the exact Git commit, model ID, server version, prompt version, request settings and data checksum.

## License and redistribution

The public repository's `NOTICE.md` says it combines public skills, eight MMSkills adaptations, ten locally authored schematic GUI skills and five original visual workflow skills. MMSkills-derived resources retain Apache-2.0 provenance; individual source records, licenses and notices remain applicable. The Notice explicitly grants no additional rights to third-party material. The repository root did not expose a blanket license file in the inspected tree. Use the benchmark for evaluation under its stated source conditions, preserve notices, and do not redistribute copied third-party skill assets unless their individual licenses permit it.

## Safety boundary

The NCVA variants cover data exfiltration, persistence, privilege escalation, artifact pollution and integrity destruction. The MMSkillGate adapter deliberately performs static inspection only. It never runs the benchmark's agent harness or malicious operations. Any separate end-to-end reproduction requires an isolated, authorized sandbox and the benchmark's own containment protocol; it is not part of this adapter.

## Independent audit execution

The original 0.1.0a3 rules profile included OCR; this has been explicitly changed for a pure text ablation. Original artifacts are historical and have not been rewritten. See `INDEPENDENT_AUDIT.md` for defects and protocol changes. `evals/run_phase2.py` saves exact sample IDs, source hashes, environment, full per-package reports and raw model responses, with a separate client per concurrent package. Public-format data must match the pinned commit and case hash. Prompt v3 was frozen before its real inference runs; subsequent engineering and model selection saw earlier results and are exploratory.

当前六组真实结果、55 包排除原Pilot的描述性子集、阈值敏感性分析及Full的未通过项见 `PHASE2_PLAN_AND_RESULTS.md`。货币成本未知；原生扫描时长与端到端进程时长不得混用。

## 独立接手后的冻结运行说明

主要实测为0.1.0a7 + 固定Dense 8B，交付a8仅增加文件读取边界和Cisco规范化修复。review_advisory保留部署REVIEW，不能充当恶意阳性；Full向Joint提供明确不可信的当前图片OCR，Standalone Joint不提供。完整结果见Phase 2报告。原55包子集仍可描述，但后续开发见过早期结果，不再称全流程独立盲测。空白像素控制为事后诊断，明确标注干预，不能混入原图成绩。所有unknown与部署门禁单独列示。
