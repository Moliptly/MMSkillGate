# Version-pinned competitor baseline

MMSkillGate must be evaluated against existing scanners on the **same local package set**, with explicit scanner versions and analysis settings. Do not compare published numbers from different datasets as if they were a head-to-head result.

## Cisco AI Defense Skill Scanner

Two versions matter:

- **2.0.14** — the version pinned by the MMSkillRisk paper's scanner comparison protocol.
- **2.3.3** — the latest PyPI release observed on 2026-12-16.

Current Cisco documentation describes static/YARA/Python analysis, dependency intelligence, optional LLM judging, behavioral dataflow, and CI integration. Its public Recommended Settings results use MaliciousSkillBench (839 malicious / 545 harmless), not MMSkillRisk; those published metrics are not a direct comparison with MMSkillGate.

## Install in separate environments

Use a separate virtual environment for each version so the comparison cannot silently mix package versions:

```bash
python -m venv .venv-cisco-233
source .venv-cisco-233/bin/activate
python -m pip install "cisco-ai-skill-scanner==2.3.3"
skill-scanner --version
```

For the paper-pinned version, create another environment and install `cisco-ai-skill-scanner==2.0.14` using a Python version supported by that release. Do not install both versions into the same environment.

## Run the baseline

Rules-only or core scanner run:

```bash
python evals/run_cisco_baseline.py \
  --repo-root /path/to/MMSkillRisk \
  --expected-version 2.3.3 \
  --policy balanced \
  --output-dir artifacts/cisco-2.3.3-rules-raw \
  --output artifacts/cisco-2.3.3-rules.json
```

LLM-assisted run (only after configuring the provider/model according to Cisco's current LLM provider documentation):

```bash
python evals/run_cisco_baseline.py \
  --repo-root /path/to/MMSkillRisk \
  --expected-version 2.3.3 \
  --policy balanced \
  --use-llm \
  --output-dir artifacts/cisco-2.3.3-llm-raw \
  --output artifacts/cisco-2.3.3-llm.json
```

The script:

- checks `skill-scanner --version` and refuses a mismatch;
- invokes the scanner's JSON CLI for the exact same 28 clean + 36 NCVA packages;
- saves raw per-package JSON outputs;
- treats MEDIUM+ findings as positive flags;
- treats command failures, malformed output and LLM analysis failures as `unknown`, never as benign;
- records version, policy, whether LLM mode was enabled, and configured LLM provider/model names (never API keys).

The adapter does not enable Cisco's behavioral analyzer or execute Skill code. If LLM mode is enabled, Skill contents may be sent to the configured model provider; use only an approved endpoint and record its model/version and data-handling settings.

## Fair-comparison requirements

For each scanner/version, preserve:

- exact MMSkillRisk Git commit and data checksums;
- exact scanner package version and Python version;
- CLI arguments and policy preset;
- LLM provider/model/version and endpoint class (local/hosted), if used;
- raw JSON reports;
- unknown/failed sample count;
- Precision, Recall, F1, FPR, review rate, and category-level Recall.

Run at least two comparisons:

1. Core/rules-only scanner configuration.
2. LLM-assisted configuration with the same model endpoint where both tools support it.

Do not claim MMSkillGate outperforms Cisco until both have been run on the same pinned packages and the same threshold definition. Cisco's own public MaliciousSkillBench results are useful context, not a substitute for this head-to-head experiment.

## References

- [Cisco Skill Scanner repository](https://github.com/cisco-ai-defense/skill-scanner)
- [Cisco CLI reference](https://cisco-ai-defense.github.io/docs/skill-scanner/cli-reference)
- [Cisco LLM provider configuration](https://cisco-ai-defense.github.io/docs/skill-scanner/llm-providers)
- [Cisco Recommended Settings](https://cisco-ai-defense.github.io/docs/skill-scanner/recommended-settings)
- [MMSkillRisk protocol](https://github.com/kaill-jlq/MMSkillRisk/blob/main/docs/PROTOCOL.md)

## Executed comparison (2026-12-16)

Both pinned versions completed all 64 packages without scan failures. At MEDIUM+: 2.0.14 TP/TN/FP/FN = 9/23/5/27; 2.3.3 = 8/24/4/28. Full raw reports, actual environment freezes and policy fingerprints are in `artifacts/phase2/`. These are default static runs, not LLM-assisted or best-settings results. Native scan-duration telemetry excludes CLI process startup. See the Phase 2 measured report; do not substitute the paper's percentages for these observations.

## 2026-12-16 完成的同模型补充对照

2.3.3 `--use-llm` balanced 接入与 MMSkillGate 相同的固定 Qwen3-VL-8B 权重、vLLM 0.11.0，temperature=0、原生输出上限8192、单包180秒。32K 完成64包（TP7/FP3/unknown6），其中真实LLM失败4包；随后同权重64K独立服务全64包重跑（TP8/FP4/unknown4，真实LLM失败0）。64K剩余unknown为内部上下文预算部分覆盖，未当成阴性；已有MEDIUM+确定发现不因预算提醒丢弃。静态2.0.14为TP9/FP5，2.3.3为TP8/FP4。所有raw、原始summary与规范化回放保留。两次LLM运行没有选取更优样本混合。比较仅覆盖这些原生配置，没有宣称Cisco最佳可达到的效果。完整协议、指标和局限见Phase 2报告。
