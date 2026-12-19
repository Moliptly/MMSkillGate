> 当前验收以 [Phase 2 实测报告](PHASE2_PLAN_AND_RESULTS.md) 为准：Dense 8B Joint TP36/36、FP2/25、3 clean unknown；Full 更差。下文若描述早期失败结果，属于历史记录，不代表当前主要运行。

# 开源安全奖励计划参赛项目说明（初稿）

> 本文件用于报名和后续参赛材料准备。项目地址、参赛人信息、导师信息和正式实验数据需由参赛者确认后补充。不得将计划中的功能写成已完成成果。

## 项目名称

MMSkillGate：面向 AI Agent Skills 的多模态安全审计与完整性验证工具

## 建议申报赛道

原创开源软件赛道。

## 项目简介

随着 AI Agent 通过 Skills 扩展专业知识和操作流程，Skill 包中的指令、脚本、依赖和图片资源逐渐成为影响 Agent 行为的重要输入。现有安全检查通常关注文本指令和代码行为，而图片等视觉资源可能以操作示意、截图或流程图的形式参与 Agent 的决策；同时，Skill 在扫描后还可能发生文件替换或更新漂移，导致扫描结论与实际加载内容不一致。

MMSkillGate 面向 Agent Skills 软件包，提供文件清点、元数据校验、文本与图片 OCR 检查、可选视觉语言模型分析、跨模态风险关联以及内容完整性验证。系统将 Text-only、Image-only 和 Text+Image Joint 三种分析视角分开记录，并在图片语义未覆盖、模型推理失败或包内容在扫描期间发生变化时明确报告风险状态，避免将检查缺失误判为安全。项目同时支持 Ed25519 对独立完整性快照进行签名和验证，为后续安装前审计与加载门禁提供基础。

## 已实现功能（截至 2026-12-16，需以最终代码版本为准）

- Agent Skills `SKILL.md` frontmatter 安全解析与元数据规范检查。
- 文件清单、逐文件 SHA-256、确定性包根哈希。
- 文本规则扫描和隐藏 Unicode 检测。
- Tesseract 图片 OCR 与图文指令引用关联。
- 可选 OpenAI-compatible VLM 的 Text-only、Image-only、Joint 三视角分析接口，支持 `/models` 探测、有限重试、响应校验和请求遥测。
- `rules`、`ocr`、`text-vlm`、`image-vlm`、`joint-vlm`、`full` 六种可控分析配置。
- `ALLOW / REVIEW / BLOCK / SCAN_FAILED` 四态决策与覆盖缺口报告。
- 独立完整性快照、Ed25519 签名和签名验证。
- JSON / SARIF 2.1.0 报告、CLI、合成回归样本、自动化测试和基础 GitHub Actions 工作流。
- MMSkillRisk 静态包级评测适配器，校验公开数据的 case index 与 Skill 包文件哈希；不会执行不可信 Skill 或 Agent 任务。

## 计划继续完成的功能

- 继续改进Full融合误报、长上下文覆盖和重复运行稳定性；固定基准Joint为36/36检出、2/25误报、3 clean unknown，单集开发结果不能声明全面领先。
- ZIP 安全导入和完整 CI/CD 门禁。
- 与现有 Agent Skills 扫描器的可选扩展适配。
- 公钥分发、密钥轮换、透明日志与 Agent Runtime 加载前校验。
- 外部开发者试用、真实集成和可核验采用量统计。

## 项目差异化方向

项目不以替代已有静态代码扫描器为目标，而是聚焦 Skill 图片资源引入的多模态指令风险，以及扫描结果与后续加载内容的一致性。核心验证问题包括：单独检查文本或图片是否会遗漏联合风险；未完成视觉语义检查时能否避免错误放行；文件在扫描后发生变化时能否被检测；签名快照能否在受信公钥下验证来源完整性。

## 初始数据与证明材料待补项

- 固定 GitHub 项目地址：https://github.com/Moliptly/MMSkillGate ，已创建公开仓库。
- 当前源码版本0.1.1a1；首个公开commit为d07f2ceff701bf6475f0fc1456ef23338c51a9c8，后续版本以实际tag/release为准。
- 公开基准实验结果：六组真实消融及Cisco静态/同模型LLM对照见 `PHASE2_PLAN_AND_RESULTS.md`，须同时披露负面结论和 unknown。
- 外部集成与用户采用证明：待取得授权后填写。
- 下载量与统计周期：按 GitHub Release / PyPI / Docker 官方统计口径填写。

2026-12-19工程补充：99项本地测试、Linux Python3.10–3.13 CI及Windows安装/CLI/签名烟测均通过；修复扫描后快照漂移与离线验收策略校验缺陷。AI辅助范围据实说明，不能把导入提交、CI安装或维护者自测计为人工原创代码量或外部采用。报名由参赛者自行发送，尚无提交回执。
