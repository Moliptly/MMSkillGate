# Architecture

MMSkillGate separates package inspection, semantic analysis, reporting and integrity verification.

```mermaid
flowchart LR
  P[Skill package] --> I[Inventory and metadata]
  I --> R[Rules and optional OCR]
  I --> V[Explicitly enabled VLM views]
  R --> D[Findings and coverage]
  V --> D
  D --> J[JSON or SARIF report]
  I --> H[Content hash]
  H --> S[Snapshot export with scan-hash check]
  S --> K[Optional signature]
  K --> C[Verify before application activation]
```

`inventory.py` reads supported resources, records file hashes and checks mutation. `manifest.py` validates Skill metadata. `rules.py` and `multimodal.py` provide the detection stages; `scanner.py` combines findings and coverage. `benchmark.py` adapts the pinned package panel and computes detection metrics separately from deployment decisions. `integrity.py` creates and verifies snapshots and signatures. `cli.py` exposes these operations.

Reports refer to the scanned root hash. Exporting a scan snapshot requires the current inventory to match that hash. Applications must protect the reference and recheck the content they will activate; MMSkillGate does not provide a runtime sandbox or execute the package.
