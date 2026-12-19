> 当前验收以 [Phase 2 实测报告](PHASE2_PLAN_AND_RESULTS.md) 为准：Dense 8B Joint TP36/36、FP2/25、3 clean unknown；Full 更差。下文若描述早期失败结果，属于历史记录，不代表当前主要运行。

# MMSkillGate 答辩演示脚本（建议 5 分钟）

## 0:00–0:40 项目问题

Agent Skills 不只是文本提示，还可能包含脚本、依赖、图片和其他资源。只检查 `SKILL.md` 可能遗漏图片中携带的指令；只在安装时扫描，也无法保证稍后加载的仍是同一份内容。

## 0:40–1:30 正常样本扫描

先创建本次专用中间目录 `mkdir -p .agent-work/demo`。运行：

```bash
mmskillgate scan tests/fixtures/benign-skill --output .agent-work/demo/benign-report.json
```

展示 `ALLOW`、文件清单、哈希和检查覆盖范围。说明 `ALLOW` 仅代表当前启用检查未发现问题，不是绝对安全认证。

## 1:30–2:40 图文联合风险样本

运行：

```bash
mmskillgate scan tests/fixtures/multimodal-risk --output .agent-work/demo/risk-report.json
```

展示：

- `SKILL.md` 将操作指令委托给 workflow 图片；
- OCR 从图片中识别出指令覆盖和敏感信息外传文本；
- 系统将两种证据关联为 `CROSS_MODAL_INSTRUCTION_CHAIN`；
- 最终状态为 `BLOCK`；
- 因未配置 VLM，系统仍报告图片语义检查缺口，不声称完成了完整视觉语义审计。

## 2:40–4:00 完整性与签名

```bash
mmskillgate snapshot tests/fixtures/benign-skill --output .agent-work/demo/skill.snapshot.json
mmskillgate keygen --private-key .agent-work/demo/mmskillgate-private.pem --public-key .agent-work/demo/mmskillgate-public.pem
mmskillgate sign --manifest .agent-work/demo/skill.snapshot.json --private-key .agent-work/demo/mmskillgate-private.pem --output .agent-work/demo/skill.snapshot.signed.json
mmskillgate verify tests/fixtures/benign-skill --manifest .agent-work/demo/skill.snapshot.signed.json --public-key .agent-work/demo/mmskillgate-public.pem
```

建议演示中再修改 `SKILL.md` 并重新执行 verify，展示文件变更会触发 `BLOCK`。私钥必须使用临时目录或安全密钥目录，演示结束后清理，不得上传到仓库。

## 4:00–5:00 局限与下一步

展示固定64包真实消融：Dense Joint检出36/36，FP2/25，3 clean unknown；Full误报更多。说明阶段目标仅点估计达到，不能据此无人值守放行；完整 Agent Runtime 拦截、透明日志和全部格式支持仍未完成。展示测试结果、覆盖率和开发计划，避免把合成样本结果包装成公开基准成绩。
