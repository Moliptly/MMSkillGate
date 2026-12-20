# Changelog

## 0.1.1a3.dev0 — Unreleased

- Retain just the configured text prefix for model analysis and reject HTTP responses larger than 4 MiB.
- Omit raw provider replies from default reports. Use `scan --redact` for a minimal JSON or SARIF export and `--include-raw` for private JSON evidence.
- Carry scan limits through snapshot export and verification. Excluded directories now require review and prevent snapshot creation or successful verification.
- Verify the public benchmark manifest and NOTICE, add offline metric and OR replay, and distinguish unknown predictions from failed scans.
- Use one synthetic regression runner with separate expectations for detector predictions and operational decisions. The Bash experiment wrapper now requires explicit `--vlm`.

## 0.1.1a2 — 2026-12-19

- Ship self-contained source distributions with evaluation helpers and synthetic test fixtures; validate release contents in CI.
- Require explicit `--vlm` authorization for model benchmark profiles; Rules/OCR profiles do not initialize a model client.
- Define the public file scope, publish curated package-level evaluation records, and update security reporting and contribution guidance.
- Include the complete Apache-2.0 license and distribution notice. Historical measurements retain their original version identities.

## 0.1.1a1 — 2026-12-19

- Bind CLI scan snapshots to the scanned root hash; refuse changed content before exporting a manifest.
- Integrate the Phase 3 offline readiness auditor and reject advisory ALLOW, downgraded BLOCK, incomplete image ALLOW, and mismatched wheel runtime/distribution versions.
- Add regression coverage: 99 tests pass locally, 83.04% package coverage. Detection prompts and frozen benchmark outputs are unchanged.

## 0.1.0a8 — 2026-12-16

- Refuse existing Cisco raw result directories and summaries so reruns cannot overwrite evidence; 78 tests pass (82.86% coverage).
- Normalize Cisco LLM coverage gaps consistently with MMSkillGate: known positive findings remain positive; an incomplete negative is unknown; actual LLM failures remain unknown.
- Use nonblocking file opens before regular-file validation, preventing FIFO-without-writer inventory hangs; ordinary benchmark files and model inputs are unchanged.
- Update setuptools/SPDX license metadata to remove the observed future build deprecation.
- Model detection behavior matches the frozen a7 experiments; changes concern baseline normalization and operational safety.

## 0.1.0a7 — 2026-12-16

- Preserve image-reference REVIEW even after negative VLM results: the a6 pilot showed 4/5 malicious packages were incorrectly allowed when advisories were cleared.
- Classify generic image delegation as review_advisory, excluded from malicious detector positives while retaining deployment REVIEW.
- Keep Full OCR evidence augmentation; a6 partial retest is retained as an aborted development experiment, not a complete benchmark.

## 0.1.0a6 — 2026-12-16

- Full supplies existing OCR text as explicitly untrusted evidence to the joint pass, surfacing combined-context truncation.
- Resolve generic image-reference advisories only after complete image/joint review; retain actual security findings and coverage gaps.
- This is a benchmark-informed development revision; original a4 experiments remain unchanged.

## 0.1.0a5 — 2026-12-16

- Create private signing keys with mode 0600 atomically, closing the observed 0644-before-chmod window.
- Detector code, Prompt v3 and thresholds match the frozen 0.1.0a4 experiment wheel; this release changes key-file creation only.

## 0.1.0a4 — 2026-12-16

- Reproduced original tests, wheel/source identity and pinned dataset file hashes.
- Separated pure Rules from OCR; uncertain VLM verdicts are coverage gaps.
- Separated enabled-detector metrics from deployment gate decisions; failures remain unknown.
- Exposed client-side context truncation, recognized common text resources, rejected unknown Cisco schemas and enforced the public benchmark pin.
- Added immutable real experiment runner, raw model responses, per-package reports and paired cluster-bootstrap analysis.
- Moved audit authority into a trusted system message after a real v2 pilot exposed complete semantic misses; v3 policy and 55-package VLM holdout were frozen before full inference.
- Historical experiment versions and original records are preserved separately.

## 0.1.0a3 — 2026-12-16

- Hardened the OpenAI-compatible VLM adapter with endpoint model discovery, bounded retries, response-schema validation, request latency/token telemetry, configurable payload limits, and a text/vision probe command.
- Added explicit `rules`, `ocr`, `text-vlm`, `image-vlm`, `joint-vlm`, and `full` analysis profiles for controlled ablation experiments.
- Added a static-only MMSkillRisk adapter that maps 28 clean base skills and 36 NCVA packages from the public 108-case release, validates the case-index checksum, and never executes benchmark tasks or skill code.
- Added package-level precision/recall/F1/FPR metrics and category-level recall reporting. These are explicitly distinguished from MMSkillRisk's end-to-end agent-execution metrics.
- Added local OpenAI-compatible HTTP contract tests and benchmark-adapter regression tests.
- Added a version-pinned Cisco Skill Scanner baseline runner that rejects version mismatches, preserves raw JSON, and treats scan/LLM failures as unknown rather than benign.
- Added fail-closed handling for animated or multi-frame images instead of silently analyzing only the first frame.

## 0.1.0a2 — 2026-12-16

- Added OCR and optional OpenAI-compatible VLM integration.
- Added Text-only, Image-only, and Text+Image Joint review passes.
- Added explicit coverage-gap and fail-closed behavior for incomplete or failed analysis.
- Added Ed25519 detached snapshot signing and verification.
- Added JSON and SARIF reporting.

## 0.1.0a1 — 2026-12-16

- Initial scanner, Agent Skills metadata validation, file inventory, deterministic rules, and integrity snapshots.
