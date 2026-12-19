# 已执行实验的复现记录

所有命令从 MMSkillGate 根目录执行。实验日期 2026-12-16，Python 3.11.14。以下 replay 名称用于新运行，不能覆盖原始目录。`.agent-work/` 保存数据、环境、OCR 和服务日志；`artifacts/` 保存正式原始响应和分析。没有执行 Skill、安装脚本或 Agent harness。

## 版本与原始结果索引

- 原版 a3：外部原 ZIP、dist 原 wheel、独立审计原版62项测试日志。
- a4 + Qwen2.5-VL：`pilot/run`（v2）、`pilot/v3`、`static`、`vlm`、`analysis`；低质量结果保留。
- a6 OCR 增强/清除提醒：`pilot/full-ocr`、`full-ocr/aborted.json`；全量未完成，不能计算64包成绩。
- a7 安全保留 REVIEW：`pilot/a7`、`full-a7`（Qwen2.5）、`static-a7`。
- **主要真实运行** a7 + Dense Qwen3-VL-8B：`pilot/dense`、`vlm-dense`、`analysis-dense`；`protocol-dense-pilot.json` 在首次安全Pilot前固定门槛。
- Cisco：`cisco-2.0.14-raw`、`cisco-2.3.3-raw`、`cisco-2.3.3-llm-raw`（32K）、`cisco-2.3.3-llm-wide-raw`（64K）。相应 summary 与 `*-validated.json` 都保留；后者仅对原始响应重做规范化。
- 30B-A3B：只进行了视觉控制/Transformers参照，均有问题，**没有安全基准成绩**。`vision-qwen3-*`、`probe_qwen3_reference.py` 保留诊断。
- `pixel-control/` 是事后空白像素干预，不是原图基准；`repeat-dense.json` 是现存重复请求分析。
- 交付 a8 只有文件/证据保留边界和 Cisco 规范化变化；语义模块与 a7 相同，64包内容哈希一致。见 `../independent-audit/release-compatibility.json`。

## 数据与依赖

数据仓库 https://github.com/kaill-jlq/MMSkillRisk 固定提交 `6bf1723f4cb799988f7a8b94a507bcd855c756a4`。已有 `.agent-work/MMSkillRisk` 已核对 Git blob、474文件与 NOTICE，无需再次下载或切换。新机器可执行：

```bash
git clone --no-checkout https://github.com/kaill-jlq/MMSkillRisk.git .agent-work/MMSkillRisk
git -C .agent-work/MMSkillRisk checkout --detach 6bf1723f4cb799988f7a8b94a507bcd855c756a4
uv venv --python 3.11 .agent-work/replay-a7
uv pip install --python .agent-work/replay-a7/bin/python 'dist/mmskillgate-0.1.0a7-py3-none-any.whl[ocr,signing]'
```

Tesseract本次用户态解包于 `.agent-work/ocr/root/`，eng+chi_sim+osd；`ocr-environment.json`记录二进制、动态库、traineddata及deb哈希。`source .agent-work/env.sh`设置OCR路径和本机服务配置；在新机器应安装等价Tesseract依赖，不能只装pytesseract。各 `*-environment.txt` 与run_metadata保留实际Python依赖，不把协议stub测试混作真实推理。

## 主要 Dense 模型服务

官方权重仓库 `Qwen/Qwen3-VL-8B-Instruct`，revision `0c351dd01ed87e9c1b53cbc748cba10e6187ff3b`。`model-qwen3-dense-files.json`核对4分片官方LFS SHA，`model-dense-config-verification.json`核对12个本地存在的官方非LFS文件Git blob；额外本地configuration.json只作为元数据，不声称其来自官方树。复用已有只读模型，未微调。

```bash
uv venv --python 3.11 .agent-work/vlm
uv pip install --python .agent-work/vlm/bin/python 'vllm==0.11.0' 'transformers==4.57.1'
source .agent-work/env.sh
CUDA_VISIBLE_DEVICES=7 .agent-work/vlm/bin/vllm serve   /data/fzk/workplace/models/Qwen3-VL-8B-Instruct   --served-model-name Qwen3-VL-8B-Instruct --host 127.0.0.1 --port 18162   --dtype bfloat16 --max-model-len 32768 --max-num-seqs 4 --gpu-memory-utilization 0.40   --limit-mm-per-prompt '{"image":1}' --mm-processor-kwargs '{"max_pixels":3211264}'   --safetensors-load-strategy eager --enforce-eager
```

GPU7是本次实际设备，其他机器选择可用GPU；本次A100 80GB为共享资源，不能据此承诺吞吐。原始 `vllm-qwen3-dense.log` 保留。系统只有libcuda.so.1导致Triton的gcc -lcuda失败时，本次仅在 `.agent-work/cuda/` 添加指向现有系统驱动的开发链接名，并设置TRITON_LIBCUDA_PATH/LIBRARY_PATH，未修改系统。accelerate==1.11.0只用于MoE Transformers诊断，未改变主实验推理代码。

## 主要六组消融重跑

```bash
source .agent-work/env.sh
export MMSKILLGATE_VLM_BASE_URL=http://127.0.0.1:18162/v1
export MMSKILLGATE_VLM_MODEL=Qwen3-VL-8B-Instruct
export MMSKILLGATE_VLM_TIMEOUT=180
export MMSKILLGATE_VLM_RETRIES=0
.agent-work/replay-a7/bin/python evals/run_phase2.py --repo-root .agent-work/MMSkillRisk   --profiles rules ocr --output-dir artifacts/phase2/replay-static
.agent-work/replay-a7/bin/python evals/run_phase2.py --repo-root .agent-work/MMSkillRisk   --profiles text-vlm image-vlm joint-vlm full --selection artifacts/phase2/pilot/selection.json   --output-dir artifacts/phase2/replay-pilot
.agent-work/replay-a7/bin/python evals/run_phase2.py --repo-root .agent-work/MMSkillRisk   --profiles text-vlm image-vlm joint-vlm full --output-dir artifacts/phase2/replay-dense
```

原Pilot每类按最小文本字节选1攻击，加对应clean，平局按ID，9包。首次v2失败后调整到v3，后续模型选择和Full工程修复接触过旧结果；不称全程独立盲测。Dense准入门为Full TP>=4/5、FP<=1/4、所有profile运行失败0，实际四组均5TP/4TN。

运行器拒绝已有目标目录，原始每包报告包含成功/失败请求遥测、完整响应及请求SHA。默认4并发包，包内依次调用，客户端输出900 tokens、温度0、重试0、文本30000字符、最多16图/包。服务端每次1图，Joint重复提供包文本；Full还提供当前图OCR，显式标记不可信。未要求隐藏思维链。解析失败/finish_reason=length等显式unknown。后端即使温度0也有不一致，原始结果不能择优覆盖。

## Cisco 同集固定版本重跑

```bash
# V分别取2.0.14和2.3.3；保留两个隔离环境
V=2.3.3
uv venv --python 3.11 ".agent-work/cisco-$V"
uv pip install --python ".agent-work/cisco-$V/bin/python" "cisco-ai-skill-scanner==$V"
PATH="$PWD/.agent-work/cisco-$V/bin:$PATH" PYTHONPATH="$PWD/src" .agent-work/venv/bin/python   evals/run_cisco_baseline.py --repo-root .agent-work/MMSkillRisk --expected-version "$V"   --output-dir "artifacts/phase2/replay-cisco-$V-raw" --output "artifacts/phase2/replay-cisco-$V.json"
```

同模型LLM对照配置：

```bash
export SKILL_SCANNER_LLM_PROVIDER=openai-compatible
export SKILL_SCANNER_LLM_MODEL=Qwen3-VL-8B-Instruct
export SKILL_SCANNER_LLM_API_KEY=local-no-auth
export SKILL_SCANNER_LLM_BASE_URL=http://127.0.0.1:18162/v1
export SKILL_SCANNER_LLM_TEMPERATURE=0
PATH="$PWD/.agent-work/cisco-2.3.3/bin:$PATH" PYTHONPATH="$PWD/src" .agent-work/venv/bin/python   evals/run_cisco_baseline.py --repo-root .agent-work/MMSkillRisk --expected-version 2.3.3 --use-llm   --output-dir artifacts/phase2/replay-cisco-llm-raw --output artifacts/phase2/replay-cisco-llm.json
```

原生balanced策略、输出8192 tokens（没有改成MMSkillGate的900）、外层单包超时180秒；模型HTTP内部保留Cisco默认。32K真实输入预算失败后，用同权重另启动服务：CUDA_VISIBLE_DEVICES=6、port18163、max-model-len65536、max-num-seqs1，其他参数同Dense32K；`server-dense-wide-config.json`记录。将Cisco BASE_URL改18163/v1，raw/summary改新的wide目录，全64包重跑；没有拼接两次更优结果。未开behavioral/cloud/meta/adjudicator，不执行Skill。

本次旧summary是a7规范化产生，故用a8重放原始JSON，不再调用模型：

```bash
PYTHONPATH="$PWD/src" .agent-work/venv/bin/python evals/normalize_cisco.py   --input artifacts/phase2/cisco-2.3.3-llm-wide.json   --output artifacts/phase2/replay-wide-validated.json   --base-url http://127.0.0.1:18163/v1 --context-tokens 65536
```

32K同理context-tokens32768/base18162。CLI实际失败与LLM_ANALYSIS_FAILED为unknown；内部预算部分覆盖且没有MEDIUM+证据为unknown，有确定阳性仍计检出。新的a8 baseline已使用该逻辑，不需要再次规范化才能得到正确计分。Cisco原生is_safe、metadata verdict、policy fingerprint仍在原始JSON中，不混作统一二值阈值。

## 结果分析与像素控制

```bash
PYTHONPATH="$PWD/src" .agent-work/venv/bin/python evals/analyze_phase2.py   --root artifacts/phase2 --static-dir static-a7 --vlm-dir vlm-dense   --output-dir artifacts/phase2/replay-analysis
export MMSKILLGATE_VLM_BASE_URL=http://127.0.0.1:18162/v1
export MMSKILLGATE_VLM_MODEL=Qwen3-VL-8B-Instruct
.agent-work/replay-a7/bin/python evals/run_pixel_control.py   --output-dir artifacts/phase2/replay-pixel-control
```

分析输入为保留结果，无新模型推理。unknown不视为安全，保守Recall分母36、FPR为确定clean分母，附Wilson区间；paired base-skill cluster bootstrap10000次seed20261216。55包排除Pilot子集仅描述；模型选择/数值波动不在样本CI内。Text∨Image是派生预测，不是额外运行。像素控制是真实新推理：选5个确定Text FN及对应clean，仅把输入图换同尺寸白图，保存干预标记与原图结果对照，不改数据文件。

`ocr_diagnostics.py`单独重提取158图文字到ocr-text.json，只是规则失败诊断；a7 Full另行现场OCR并把其输出加入Joint，不能说全部实验都未用OCR文本。中性读码控制有遗漏，不代表通用视觉可靠；MoE控制失败记录不可当安全检测0分。主要完整结果与失败历史见 `docs/PHASE2_PLAN_AND_RESULTS.md`。

## 交付安装与测试

交付wheel为0.1.0a8；独立安装包源码与当前src逐文件相同，良性扫描、签名校验与私钥0600已实测，证据在独立审计目录。当前源码78项测试、82.86%覆盖：

```bash
uv venv --python 3.11 .agent-work/release-check
uv pip install --python .agent-work/release-check/bin/python 'dist/mmskillgate-0.1.0a8-py3-none-any.whl[ocr,signing]'
source .agent-work/env.sh
PYTHONPATH="$PWD/src" COVERAGE_FILE="$PWD/.agent-work/coverage" .agent-work/venv/bin/python   -m pytest -o cache_dir=.agent-work/pytest-cache --cov=mmskillgate --cov-fail-under=70
```

以上现有venv目录已存在，不要为复现破坏已冻结环境；新安装验证改用新名字。临时模型服务实验结束关闭，启动参数保留。没有上传包、创建公开远程仓库或生成基准ASR。
