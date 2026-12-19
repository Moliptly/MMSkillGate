# MMSkillGate

[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

> 2026-12-16 独立接手更新：原版 62 项测试已复现，固定 MMSkillRisk 的 474 个包文件已通过校验；实验口径修复及真实运行记录见 [独立审计](docs/INDEPENDENT_AUDIT.md)。当前结果以[真实实验报告](docs/PHASE2_PLAN_AND_RESULTS.md)为准。

**面向 AI Agent Skills 的多模态安全审计与内容完整性验证工具。**

MMSkillGate 是一个本地优先的 Agent Skills 安全扫描原型。它清点 Skill 包、校验 `SKILL.md`、检测文本与图片中的风险指令，并通过 SHA-256 内容快照和可选 Ed25519 签名绑定扫描结果与文件版本。

> 当前版本：**0.1.1a1**。这是早期原型，不是安全认证产品；无告警不代表绝对安全。

公开仓库包含源码、自建样本和汇总证据；第三方基准素材、原始模型响应与本地环境保留在工作区，见[发布范围](docs/PUBLIC_RELEASE.md)。

## 真实评测状态

固定 64 包 MMSkillRisk 的六组真实消融已完成。使用固定 Qwen3-VL-8B-Instruct 后端，**Joint 检出 36/36 个攻击、误报 2/25 个确定 clean，另有 3 个 clean unknown**；Text 检出 30/36，Image 检出 28/36。Full 反而为 35/36 检出、7 个 clean 误报、3 个 unknown，不应认为全部模块取并集就是最优。

推荐现有 `joint-vlm` 配置用于多模态风险排序，并保留人工 REVIEW。首轮弱模型、失败开发尝试、Cisco 固定版本静态与同模型 LLM 对照、原始响应、成本和统计边界均见[真实实验报告](docs/PHASE2_PLAN_AND_RESULTS.md)。这不是一般安全保证，也不把开发后的复测冒充全流程盲测。

2026-12-19事前固定的三次全64包Joint复验，每次均为36 TP、2 FP、3 clean unknown，包级预测与原始运行一致；响应文字仍有变化。这是同一开发面板的重复性证据，不能冒充独立测试，见[复验汇总](artifacts/phase3-repeat/summary.json)。

当前版本 0.1.1a1；新增扫描到快照的内容绑定及独立部署决策验收，Linux四版本与Windows指定安装/签名路径CI已通过；实验冻结 wheel 和源码哈希保留。已修复私钥创建权限窗口和 FIFO 阻塞；一般图片引用提醒不计为恶意检出，但仍保留 REVIEW，不因模型阴性就自动放行。

## 当前能力

- Agent Skills `SKILL.md` YAML Frontmatter 解析与规范校验。
- 文件清点、SHA-256、确定性根哈希、符号链接边界和扫描前后变更检测。
- 可选 Ed25519 快照签名与验证。
- 静态规则：提示词覆盖、敏感信息外传、下载后执行、破坏性命令、混淆执行、隐藏 Unicode 等。
- Pillow + Tesseract 图片 OCR。
- OpenAI-compatible VLM：`/models` 模型发现、文本/图像探测、有限重试、响应结构校验、请求延迟和 Token 统计。
- Text-only、Image-only、Text+Image Joint 三种分析视角。
- 六种消融配置：`rules`、`ocr`、`text-vlm`、`image-vlm`、`joint-vlm`、`full`。
- MMSkillRisk 静态包级评测适配器：校验 case index 和 Skill 包文件 SHA-256；只扫描文件，不执行 Agent、任务或 Skill 脚本。
- JSON / SARIF 2.1.0 报告及 `ALLOW`、`REVIEW`、`BLOCK`、`SCAN_FAILED` 决策。

## 安装

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate.bat (cmd)
git clone https://github.com/Moliptly/MMSkillGate.git
cd MMSkillGate
python -m pip install -e ".[dev,ocr]"
```

OCR 还需要系统安装 Tesseract，默认语言为 `eng+chi_sim`。

## 使用

```bash
mmskillgate scan ./my-skill --output scan.json --manifest-out ./my-skill.snapshot.json
mmskillgate scan ./my-skill --format sarif --output scan.sarif
mmskillgate verify ./my-skill --manifest ./my-skill.snapshot.json
mmskillgate vlm-check
```

配置 VLM（只有显式启用 `--vlm` 或 VLM-only profile 才会发送 Skill 内容）：

```bash
export MMSKILLGATE_VLM_BASE_URL="http://127.0.0.1:10016/v1"
export MMSKILLGATE_VLM_MODEL="your-served-vlm-model"
# 可选：
export MMSKILLGATE_VLM_API_KEY="..."
mmskillgate vlm-check
mmskillgate scan ./my-skill --vlm --analysis-profile full --output scan.json
```

详细配置见 [`docs/VLM_SETUP.md`](docs/VLM_SETUP.md)。

## MMSkillRisk 静态评测

先按 [`docs/MMSKILLRISK_PROTOCOL.md`](docs/MMSKILLRISK_PROTOCOL.md) 下载并校验固定版本数据，再执行：

```bash
mmskillgate benchmark mmskillrisk \
  --repo-root ../MMSkillRisk \
  --profiles rules ocr \
  --output artifacts/mmskillrisk-static-ablation.json
```

真实 VLM 配置完成后，再运行 `text-vlm`、`image-vlm`、`joint-vlm` 和 `full`。可在能访问 SGLang/vLLM 的服务器上执行 [`scripts/run_phase2_remote.sh`](scripts/run_phase2_remote.sh)。本适配器只测静态 Skill 包筛查，不执行 MMSkillRisk 的 Agent Harness，因此其 Precision / Recall / F1 不能与论文的 ASR、TSR、TC-ASR、VIAR 混为一谈。

## 开发与测试

```bash
python -m pip install -e ".[dev,ocr]"
pytest
python evals/run_eval.py
python evals/run_synthetic_ablation.py
```

两个合成样本只用于验证代码链路，不是公开基准成绩。Phase 2 已完成六组真实消融及固定版本 Cisco 静态/同模型 LLM 对照；Joint 达到阶段目标的点估计，Full 和无人值守自动放行仍未通过质量验收。原版 62 项测试已复现；当前 99 项测试通过。详见 [`docs/PHASE2_PLAN_AND_RESULTS.md`](docs/PHASE2_PLAN_AND_RESULTS.md)。

## 决策状态

| 状态 | 含义 |
|---|---|
| ALLOW | 当前已启用检查未发现问题，不构成安全认证 |
| REVIEW | 存在风险发现或检查覆盖缺口 |
| BLOCK | 存在高危发现或完整性不匹配 |
| SCAN_FAILED | 文件读取、清点或已请求的 VLM 阶段失败；不得视为放行 |

## 主要文档

- [`docs/PROJECT_PLAN.md`](docs/PROJECT_PLAN.md)：赛题与开发计划。
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)：系统架构。
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)：威胁模型。
- [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md)：研究与竞品调研。
- [`docs/PHASE2_PLAN_AND_RESULTS.md`](docs/PHASE2_PLAN_AND_RESULTS.md)：Phase 2 结果与未完成项。
- [`docs/VLM_SETUP.md`](docs/VLM_SETUP.md)：SGLang / vLLM 配置。
- [`docs/MMSKILLRISK_PROTOCOL.md`](docs/MMSKILLRISK_PROTOCOL.md)：公开基准静态评测协议。
- [`docs/COMPETITOR_BASELINE.md`](docs/COMPETITOR_BASELINE.md)：Cisco Skill Scanner 版本固定的对比实验流程。
- [`scripts/run_phase2_remote.sh`](scripts/run_phase2_remote.sh)：远程 Phase 2 实验执行脚本。

## 负责任使用

仅扫描自己拥有或获授权评估的 Skill。MMSkillGate 不执行 Skill 脚本、不安装其依赖，也不激活 Skill。扫描结果仅供辅助决策，应结合人工审核、沙箱、最小权限和可信来源验证。
