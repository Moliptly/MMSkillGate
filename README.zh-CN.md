# MMSkillGate：面向 AI Agent Skills 的多模态安全门禁

[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

[English](README.md) · [快速上手](#安装与快速使用) · [评测结果](docs/EVALUATION.md) · [下载版本](https://github.com/Moliptly/MMSkillGate/releases)

**看懂图文指令，守住 Skill 入口。**

一份 Skill 的风险线索，可能藏在正文与配图的关系里。MMSkillGate 面向 Agent Skills，在加载前联合审查文本、图片及二者的指令关系，输出风险发现与检查覆盖范围；审查后，通过内容快照和可选签名核验，确认待加载文件与已审查内容一致。

![MMSkillGate：将文本与图片联合审查，生成风险报告，并通过内容指纹核验 Skill。](docs/assets/banner.png)

从本地规则检查开始，按需接入 OCR 与视觉语言模型，把多模态安全审查融入现有开发与审核流程。

## 从图文审查到内容核验

| 核心能力 | 带来的价值 |
|---|---|
| **图文联合审查** | 结合 Skill 正文与每张图片分析指令关系，同时支持独立文本、独立图片审查。 |
| **结构化风险证据** | 输出 JSON/SARIF、检查覆盖范围和明确退出码，供人工复核或自动化流程使用。 |
| **内容完整性验证** | 使用哈希快照、可选 Ed25519 签名与加载前校验，发现审查后的文件变化。 |
| **模型调用自主可控** | 规则与 OCR 在本地运行；明确启用后，才调用配置的 OpenAI 兼容模型端点。 |

适用于接入第三方 Skills 前的安全审查、Skill 更新与分发时的内容核验，以及需要结构化报告的审核流程。

## 安装与快速使用

需要 Python 3.10 或更新版本。[发行页](https://github.com/Moliptly/MMSkillGate/releases) 的 wheel 提供命令行和库。以下示例使用源码中的测试样例，部分新选项需要安装 0.1.1a2 之后的开发版。

```bash
git clone https://github.com/Moliptly/MMSkillGate.git
cd MMSkillGate
python -m venv .venv
source .venv/bin/activate
python -m pip install ".[ocr,signing]"
mkdir -p .agent-work/demo
mmskillgate scan tests/fixtures/benign-skill -o .agent-work/demo/report.json \
  --manifest-out .agent-work/demo/skill.snapshot.json
mmskillgate verify tests/fixtures/benign-skill \
  --manifest .agent-work/demo/skill.snapshot.json
```

此示例无需 GPU 或模型服务。Windows PowerShell 可使用 `.venv\Scripts\Activate.ps1`，也可直接运行 `.venv\Scripts\python.exe`。OCR 需要另装 Tesseract 和语言数据；仅安装英文数据时使用 `--ocr-languages eng`。再次创建快照时应选择新的文件名。

## 多模态分析

支持 `rules`、`ocr`、`text-vlm`、`image-vlm`、`joint-vlm` 和 `full` 六种配置。Joint 将 Skill 文本与当前图片一起审查，Full 汇总多个检测阶段的信号。

```bash
export MMSKILLGATE_VLM_BASE_URL="http://127.0.0.1:8000/v1"
export MMSKILLGATE_VLM_MODEL="your-served-vision-model"
mmskillgate vlm-check
mmskillgate scan ./my-skill --vlm --analysis-profile joint-vlm \
  --max-images-for-vlm 16 -o .agent-work/joint-report.json
```

`scan` 和 `benchmark` 通过 `--vlm` 明确授权把文本、图片发送到已配置的端点；所选配置决定执行的视角。规则/OCR 配置不调用模型。`vlm-check` 是主动探测命令，只使用生成的测试内容。直接调用 Python API 或评测运行器同样需要操作员明确执行。配置方法及数据处理说明见 [VLM_SETUP](docs/VLM_SETUP.md)。

## 报告与验证

默认 `full` 扫描在本地执行规则和适用的 OCR。只有显式指定 `--vlm` 并配置端点后才运行模型分析，实际完成的视角见 `coverage.vlm_views_completed`。

**分享报告前请使用 `--redact` 并检查结果。** 默认 JSON 和 SARIF 会去掉模型原始回复，但仍可能包含文件名、证据原文和模型摘要。精简报告保留判定、内容哈希、规则编号和部分覆盖信息。快照、评测日志及通过 `--include-raw` 保存的 JSON 需单独保管。

```bash
mmskillgate scan tests/fixtures/benign-skill --redact --format sarif -o .agent-work/demo/share.sarif
```

快照沿用扫描时的文件数量和大小上限。若扫描排除了版本控制或缓存目录，报告会列出目录，快照创建或验证将无法通过。请先导出实际要加载的文件，再重新扫描。详见[检查范围](docs/THREAT_MODEL.md)。

退出码：`ALLOW=0`、`REVIEW=1`、`BLOCK=2`、`SCAN_FAILED=3`。报告包含风险证据、检查覆盖范围和内容哈希；`--format sarif` 可供 CI 工具读取。当前为预览版，适用于审查工作流；检测阴性不是加载授权，扫描器不会执行 Skill 脚本。

支持独立快照、Ed25519 签名与受信公钥验证。快照和密钥应保存在 Skill 目录外。签名验证确认内容与受保护清单一致，不代表内容本身无风险。

## 实验结果

在固定 MMSkillRisk 的 64 包实验中，**Joint 检出 36/36 个攻击包**，Text-only 为 30/36，Image-only 为 28/36。Joint 在 25 个已判定正常包中误报 2 个，另有 3 个正常包 unknown。三次额外全量 Joint 重复保持了相同的包级预测。

**人工复核工作量**也应计入评估。Joint 在 28 个正常包中自动放行 0 个、转人工复核 26 个、阻断 2 个。用已保存的 Text 和 Image 预测做逻辑或，能检出 35/36 个攻击包，正常包中有 4 个误报、4 个未知。该对照没有新增模型推理。

实验配置为冻结的 MMSkillGate 0.1.0a7 与 Qwen3-VL-8B-Instruct。评测使用开发阶段已接触的固定 64 包面板，额外重复沿用同一批样本；完整协议说明适用范围、unknown 统计和不确定性。

[评测协议与结果](docs/EVALUATION.md)保留六组消融、固定版本 Cisco 对照、unknown 分母及重复性说明。[结构化结果](artifacts/benchmarks/mmskillrisk.json)提供逐包判定，不包含原始图片或模型回复。

## 项目文档

[架构](docs/ARCHITECTURE.md) · [威胁模型](docs/THREAT_MODEL.md) · [参与贡献](CONTRIBUTING.md) · [安全报告](SECURITY.md) · [发布范围](docs/RELEASE_POLICY.md)

采用 [Apache-2.0](LICENSE) 许可；归属及分发范围见 [NOTICE](NOTICE)。
