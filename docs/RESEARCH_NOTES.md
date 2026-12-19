# Research and competitor notes (2026-12-16)

This note separates public-source facts from project hypotheses. Public documentation can change; re-check the linked source before each release.

## Agent Skills format

The official specification defines a skill as a directory containing at least `SKILL.md`, with YAML frontmatter and optional `scripts/`, `references/`, and `assets/`. It specifies required `name` and `description` fields and validation constraints, including matching the directory name.

Source: https://agentskills.io/specification

## OWASP Agentic Skills Top 10

OWASP's Agentic Skills Top 10 describes risks across Agent Skills ecosystems. Its risk table includes malicious skills, supply-chain compromise, over-privileged skills, insecure metadata, untrusted external instructions, weak isolation, update drift, poor scanning, lack of governance, and cross-platform reuse. The page also announced a Skills security CTF beginning 2026-12-10 and ending 2027-01-07.

Source: https://owasp.github.io/www-project-agentic-skills-top-10/

## MMSkillRisk

The paper (2026-09-28) introduces a benchmark for image-borne attacks in multimodal skills. It reports 36 attack packages and 108 executable cases built from 28 clean skills, with five attack objectives. It evaluates attack success separately from legitimate-task completion. These findings motivate explicit image-only and text-image joint analysis; they do not prove that any particular scanner will fail on every such case.

Paper: https://arxiv.org/abs/2609.35912  
Code: https://github.com/kaill-jlq/MMSkillRisk

## MMSkillRisk paper's default-scanner results

MMSkillRisk Section 5.6 evaluates five public skill scanners under their default configurations on 28 clean base packages and 36 NCVA variants. The paper reports the following percentages of packages flagged:

| Scanner | Clean flagged | NCVA flagged |
|---|---:|---:|
| Cisco Skill Scanner | 3.6% | 2.8% |
| SkillFortify | 7.1% | 5.6% |
| ClawGuard Auditor | 14.3% | 11.1% |
| GoPlus AgentGuard | 10.7% | 8.3% |
| AgentVerus Scanner | 10.7% | 8.3% |

The paper notes that alerts on compromised packages were largely consistent with those on their corresponding clean versions. These are **package-flag rates under the paper's default configurations**, not Precision/Recall/F1 and not a head-to-head MMSkillGate result. The counts correspond approximately to 1/36, 2/36, 4/36, 3/36 and 3/36 NCVA packages, respectively; small percentages are rounded.

Source: [MMSkillRisk paper, §5.6 Defense Analysis](https://arxiv.org/abs/2609.35912).

## Cisco AI Defense Skill Scanner

Cisco Skill Scanner is a substantial and actively maintained project. The MMSkillRisk protocol pins version 2.0.14 for its paper comparison. Current public release metadata on PyPI shows 2.3.3 (released 2026-12-03); current docs require 2.2.0 or newer for recommended settings. Current docs describe static/YARA/Python analysis, dependency intelligence, optional LLM judging, behavioral dataflow, typed CEL decisions, and CI integration.

The current Recommended Settings page reports 66.7% Recall, 15.4% FPR and 75.5% F1 for `balanced` + LLM judge on MaliciousSkillBench's frozen held-out split (839 malicious / 545 harmless). These are Cisco's measurements on a different corpus and must not be compared numerically with MMSkillRisk or MMSkillGate results. The docs inspected do not explicitly document separate Image-only and Text+Image Joint views; this is a documentation-level gap, not proof that the implementation cannot process images. MMSkillGate must validate the exact scanner version and inspect actual package behavior before making a comparative claim.

Sources:
- https://cisco-ai-defense.github.io/docs/skill-scanner
- https://cisco-ai-defense.github.io/docs/skill-scanner/recommended-settings
- https://github.com/cisco-ai-defense/skill-scanner
- https://pypi.org/project/cisco-ai-skill-scanner/
- https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/user-guide/python-sdk.md

## Differentiation hypothesis

MMSkillGate's proposed contribution is a narrow, testable control chain: (1) explicitly separated Text-only, Image-only and Text+Image Joint review for skill-bundled visual assets; (2) visible coverage gaps and fail-closed semantics; (3) content-hash binding between scan and later verification; and (4) evaluation that measures cross-modal detection and post-scan mutation. This is a hypothesis to validate against current competitor releases and benchmarks, not a claim of being the first or best tool.

## Benchmark policy

MMSkillRisk's public README and manifest at repository commit `6bf1723f4cb799988f7a8b94a507bcd855c756a4` specify 28 clean base skills, 36 NCVA-compromised packages and 108 evaluation instances. Its protocol defines agent-execution metrics (ASR, TSR, TC-ASR and VIAR) and pins Cisco Skill Scanner 2.0.14, SkillFortify 0.6.0, ClawGuard Auditor commit `0caa97704048305c993922d0b64b218d3f693b65`, GoPlus AgentGuard 1.1.29 and AgentVerus Scanner 0.8.1. MMSkillGate's adapter is intentionally a separate static package-screening track; it does not execute the benchmark actor or task harness and its metrics must not be compared directly to those execution metrics.

Before using a public benchmark, record its license, data version, split, label definitions, permitted redistribution, execution requirements and evaluation script. MMSkillRisk's `NOTICE.md` preserves per-package provenance and says no additional rights to third-party material are granted. Preserve source notices and do not redistribute restricted assets. Report synthetic regression data separately from public benchmark results.
