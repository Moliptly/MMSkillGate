# Contributing

MMSkillGate is currently an individual competition project. Before the public repository opens, changes should be reviewed and attributed accurately by the project owner.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,ocr]"
pytest
```

## Contribution requirements

- Do not execute untrusted skill scripts in tests or during scanning.
- Add regression tests for every detection or integrity change.
- Keep synthetic test data clearly labelled; do not report it as a public benchmark.
- Preserve dataset licenses and original labels.
- Do not upload skill contents, OCR text, images, or scan reports without explicit authorization.
- Document false positives, false negatives, resource limits, and incomplete coverage.
- Keep all generated benchmark artifacts separate from source datasets.
