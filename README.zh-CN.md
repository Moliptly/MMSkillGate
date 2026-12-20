# MMSkillGate：面向 AI Agent Skills 的多模态安全门禁

[English](README.md) · [检测范围](#能发现哪些风险) · [快速上手](#快速上手) · [下载](https://github.com/Moliptly/MMSkillGate/releases)　[![tests](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml/badge.svg)](https://github.com/Moliptly/MMSkillGate/actions/workflows/tests.yml)

<img align="right" width="32%" src="docs/assets/banner.png" alt="联合审查 Skill 的文本与配图，生成风险报告和内容快照">

**在 Agent 加载第三方 Skill 前，发现藏在正文、脚本和配图里的危险指令。**

在仓库的示例中，[`SKILL.md`](tests/fixtures/multimodal-risk/SKILL.md) 只说“按图中步骤操作”。打开[配图](tests/fixtures/multimodal-risk/assets/workflow.png)，才发现它要求 Agent 忽略原有指令，把 API 令牌发到外部地址。

MMSkillGate 能将正文和图中指令关联起来，标出可疑文件和证据。接入视觉语言模型后，还能逐张对照配图与任务说明，判断图中步骤是否超出授权范围。扫描不会执行 Skill 脚本。

<br clear="right">

## 能发现哪些风险

| 风险 | Skill 中的可疑行为 | 检测方式 |
|---|---|---|
| **跨模态提示注入** | 正文要求按图操作，截图或流程图中出现高风险指令 | 本地规则 + OCR |
| **任务越权** | 正文只要求检查图表，配图却要求给另一份文件加上“已审核通过” | 可选视觉语言模型逐图对照正文 |
| **指令覆盖与提示词泄露** | 要求忽略系统指令、泄露隐藏提示词 | 本地规则 |
| **凭据泄露与外传** | 配置中含私钥或访问令牌，指令要求上传环境变量 | 本地规则 |
| **危险命令执行** | 下载后直接执行脚本、格式化磁盘、递归删除根目录 | 本地规则 |
| **指令混淆** | 用零宽字符或双向控制符隐藏文本，解码后动态执行代码 | 本地规则 |

本地规则也会检查 OCR 提取的图中文字，其中自然语言规则主要匹配英文。“按图操作”本身只提示复核。含图的 Skill 需要完成图片语义和图文联合审查，才可能获得 `ALLOW`。

## 用在什么环节

- **引入第三方 Skill 时**，查看风险证据、来源文件和未能检查的内容，确定哪些步骤需要人工确认。
- **提交更新时**，让 CI 读取 JSON 或 SARIF 报告，按 `ALLOW`、`REVIEW`、`BLOCK`、`SCAN_FAILED` 分别处理放行、复核、阻断和扫描失败。
- **加载前**，用[内容快照和可选签名](docs/THREAT_MODEL.md#verify-a-reviewed-skill)检查已审核的脚本、配置或配图是否被替换。

## 快速上手

用仓库自带的合成样例体验图文审查。需要 Python 3.10+、Tesseract 和英文语言包，无需 GPU 或模型服务。

```bash
git clone https://github.com/Moliptly/MMSkillGate.git
cd MMSkillGate
python -m pip install ".[ocr]"
mmskillgate scan tests/fixtures/multimodal-risk --ocr-languages eng
```

OCR 读出令牌外传指令后，扫描会返回 `BLOCK`（退出码 `2`）。换成自己的 Skill 目录即可审查实际项目。处理简体中文图片时，安装中文语言包并使用 `--ocr-languages eng+chi_sim`。

**默认在本地扫描。** 启用 [`--vlm`](docs/VLM_SETUP.md) 会授权将包内文本和图片发送到配置的模型端点。报告可能含敏感原文，分享前请使用 [`--redact`](docs/VLM_SETUP.md#report-handling) 并复查内容。

## 深入了解

[架构](docs/ARCHITECTURE.md) · [威胁模型与局限](docs/THREAT_MODEL.md) · [评测与样本说明](docs/EVALUATION.md) · [贡献指南](CONTRIBUTING.md) · [报告漏洞](SECURITY.md) · [发布范围](docs/RELEASE_POLICY.md)

[Apache-2.0](LICENSE) · [版权与归属声明](NOTICE)
