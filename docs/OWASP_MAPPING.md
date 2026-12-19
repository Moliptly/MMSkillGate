> 当前验收以 [Phase 2 实测报告](PHASE2_PLAN_AND_RESULTS.md) 为准：Dense 8B Joint TP36/36、FP2/25、3 clean unknown；Full 更差。下文若描述早期失败结果，属于历史记录，不代表当前主要运行。

# OWASP Agentic Skills Top 10 mapping

This mapping is a project scope aid, not an OWASP certification or claim of full AST10 coverage. Risk names follow the OWASP Agentic Skills Top 10 public project page reviewed on 2026-12-16.

| OWASP risk | MMSkillGate relevance | Current status | Evidence / limitation |
|---|---|---|---|
| AST01 Malicious Skills | Detect malicious instructions and suspicious bundled resources | Partial | Text rules, image OCR, optional VLM and cross-modal correlation; no complete malware analysis |
| AST02 Supply Chain Compromise | Bind scan results to exact package content | Partial | SHA-256 snapshots and Ed25519 signatures; no registry transparency or publisher reputation |
| AST03 Over-Privileged Skills | Review declared tools and requested permissions | Not implemented | `allowed-tools` is format-validated but not yet risk-scored |
| AST04 Insecure Metadata | Validate Skill metadata and YAML frontmatter | Implemented baseline | Required fields and basic constraints checked; platform-specific manifests remain out of scope |
| AST05 Untrusted External Instructions | Identify prompt override and instruction delegation | Partial | Text/OCR rules and optional semantic VLM; no full agent runtime instruction hierarchy enforcement |
| AST06 Weak Isolation | Prevent unsafe execution through sandboxing | Not implemented | Scanner never executes skill code; it does not provide a runtime sandbox |
| AST07 Update Drift | Detect content mutation after approval | Partial | Detached snapshots and Ed25519 signature verification; no automatic runtime loader hook yet |
| AST08 Poor Scanning | Improve semantic and multimodal scanning coverage | Primary focus | Three-view VLM interface, OCR, coverage-aware decisions and failure-closed behavior; six-profile real evaluation complete; Joint meets point targets on one fixed panel, Full and unattended activation do not |
| AST09 No Governance | Produce auditable machine-readable evidence | Partial | JSON reports and signed snapshots; inventory management, policy governance and audit log aggregation pending |
| AST10 Cross-Platform Reuse | Validate portable Agent Skills structure | Partial | Uses the public Agent Skills `SKILL.md` format; adapters for platform-specific manifests pending |

## Design consequence

The product should not claim to solve all ten risks. The initial competition deliverable focuses on AST01, AST02, AST04, AST05, AST07 and AST08, while explicitly documenting the risks that remain outside the current implementation.
