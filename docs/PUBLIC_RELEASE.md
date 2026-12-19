# Public release scope — 2026-12-19

The public source baseline is 0.1.1a1, developed from the byte-verified a8 + Phase 3 source provided by the maintainer. It is not a recovery of the unavailable a9–a12 source. The import and subsequent engineering are AI-assisted; commit counts are an audit trail, not a claim of manually authored original lines or external adoption.

## Included evidence

The repository publishes source, self-authored synthetic fixtures, regression tests, offline evaluators, aggregate Phase 2 results, the strengthened historical readiness audit and current install/test evidence. Historical detection evidence is frozen a7 / Qwen3-VL-8B-Instruct on 28 clean + 36 attack packages. No new quality scores are inferred from software tests. Full remains NOT_READY under the separately proposed engineering gates.

The Phase 3 changes fix CLI snapshot binding and offline audit validation. They do not change the detector prompts, rules or finding aggregation. Three new Joint runs were declared before inference in artifacts/phase3-repeat/protocol.json; all three completed with TP36/FP2/three clean unknowns, matching the original package predictions. The same 64 packages are not an independent unseen dataset; raw wording varied despite identical payloads.

## Material retained locally

Third-party benchmark images/packages and their Git objects, raw OCR/model responses, weight files, runtime environments, credentials and registration materials are not committed. Preserve MMSkillRisk NOTICE and individual licenses when obtaining the pinned dataset. No blanket redistribution rights are inferred. Historical reports reference local artifacts retained in the complete private handover; not every such path is a public download.

To reproduce model inference, obtain the pinned dataset and official model revision and follow docs/VLM_SETUP.md and the frozen experiment protocol. To reproduce the ordinary software checks, install .[dev,ocr,signing], provide Tesseract eng+chi_sim and run pytest. The Windows workflow tests installation and the generated-text CLI/signature smoke path; it does not claim Windows OCR/VLM coverage or equivalent POSIX filesystem hardening.

## Use and limitations

Use the CLI for review assistance and content-change detection. A snapshot signature proves integrity against a trusted key, not that a package is harmless or that its publisher identity has been established. REVIEW and SCAN_FAILED do not authorize loading; the scanner does not execute a Skill. Any real runtime must verify the exact content it will load and apply its own approval policy.

Publication of an alpha is not a PASS of the Full release gate or evidence of external users, downloads or competition eligibility. Those claims require their own dated evidence. The school notification supplied by the maintainer sets registration by 2026-12-29 24:00, initial data/project URL before 2027-03-15, and counting through 2027-05-31; the complete weighting formula is not included in that notification.
