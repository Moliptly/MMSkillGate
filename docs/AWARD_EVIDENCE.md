# 奖励计划证据与交付状态（2026-12-19）

参赛方向为原创开源软件／新开发项目。依据参赛者提供的学校通知：综合评价贡献量、采用量、质量、下载使用量；未给出分项权重或确保获奖的固定分数。报名截止2026-12-29 24:00，2027-03-15前提交初始数据及固定项目地址，计分截至2027-05-31。个人资料和邮件在项目外保存，不进入公开仓库。

| 维度 | 已有证据 | 尚缺证据与行动 |
|---|---|---|
| 贡献量 | 本项目独立Git历史、当前源码、回归修复、评测脚本、真实提交时间 | 逐项说明参赛者实际贡献及AI辅助范围；不把导入行数当原创手写行数，不刷提交/PR |
| 质量 | 99项本地测试、83.04%覆盖；Linux Python3.10–3.13远端CI；Windows安装/CLI/签名/变更拦截；固定公开面板真实六组及Cisco对照 | Full仍NOT_READY；需新的独立数据、运行间波动和实际业务集成。不能拿历史单次36/36当总体安全保证 |
| 采用量 | 公开仓库和可运行CLI；提供无需GPU的安装烟测及真实VLM配置 | 当前没有已核验外部集成；需用户主动试用后的授权反馈/Issue及可复核集成证明，不把自测和CI当外部采用 |
| 下载使用量 | GitHub release资产下载事件可由collect_metrics.py记录，附采集时间与API来源 | 下载事件不等于独立用户；不把CI反复安装、维护者自测或机器人计作真实采用 |

## 可复核入口

- 固定仓库：https://github.com/Moliptly/MMSkillGate 。未经参赛要求核实不要更换地址。
- 首次远端CI：https://github.com/Moliptly/MMSkillGate/actions/runs/50473467208 。5个job均通过；Windows仅验证安装与文本CLI/签名路径，不声称完成Windows OCR/VLM评测。
- artifacts/phase3-readiness/remote-ci.json：该次CI对应源码commit与各job结果。
- artifacts/phase3-readiness/release-install.json、install-smoke.json、tests-current.log：本地独立wheel与测试证据。
- artifacts/phase2/analysis-dense/：历史检测汇总。模型权重和第三方素材不进入Git。
- artifacts/phase3-repeat/protocol.json：三次额外Joint重复运行的事前固定方案；最终逐次结果统一发布，不择优。

## 阶段顺序

1. 2026-12-29前：本人核对并提交报名表，留存已发送邮件与学院确认回执。源码公开不是报名成功。
2. 质量：先量化重复推理变化，针对Full具体误报和覆盖缺口提出最小修改；冻结新协议后在独立数据验证，保留失败结果。
3. 使用：以“审查辅助+内容一致性验证”为当前Alpha用途，为实际CI/开发者试用提供安装与故障复现方式。人工REVIEW是工作流的一部分，不为提高自动ALLOW比例清除安全提醒。
4. 持续贡献：用真实Issue、测试、修复和用户反馈驱动提交；获得授权后记录具体集成，明确版本、配置、时间和局限。
5. 2027-03-15前：提交固定URL、版本/commit、实际采用和下载记录、测试/基准证据及限制说明；至2027-05-31持续留存统计。

当前完成的是可核验的Alpha发布准备与工程验证，不是全部赛题验收或获奖保证。正式量化细则、原创/个人独立参赛认定和实际报名计分起点，应向学院核对并保存原始依据。

## 首次公开预发布已完成

0.1.1a1已于2026-12-19公开预发布：https://github.com/Moliptly/MMSkillGate/releases/tag/v0.1.1a1 。精确tag commit为895729d667d6b90372764d6b5ab7470f5bfe5c5a，tag对应CI五个job通过（https://github.com/Moliptly/MMSkillGate/actions/runs/50475590008）。源码ZIP、sdist、当前wheel、历史a7复现wheel与SHA256SUMS已发布。当前wheel已从GitHub下载，与本地发布文件逐字节一致；该次下载为维护者验证，不是外部采用。

artifacts/phase3-readiness/public-release.json记录发布与CI身份；release-metrics.json是发布后API统计快照。最初project-metrics.json为发布前快照，不应将不同时间的计数混用。暂无已核验外部集成记录。报名邮件由参赛者自行发送，本轮没有获取发送或学院登记凭据；不得据此自动填报已登记日期。
