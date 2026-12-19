# Contributing

Discuss substantial behavior changes in an Issue, then submit a focused pull request from a branch or fork. Include the problem addressed, relevant tests, and any change to the documented interface or evaluation protocol.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,ocr,signing]"
python -m pytest
ruff check src tests evals scripts
python -m build
python scripts/check_distribution.py --dist-dir dist
```

OCR tests require Tesseract with eng+chi_sim. Windows has a separate installed-CLI smoke path: `python scripts/smoke_install.py`. Use generated or authorized test data; never execute untrusted Skill scripts.

## Review expectations

- Add regression coverage for behavior, integrity and data-handling changes.
- Preserve original benchmark labels and versioned measurement protocols. Distinguish synthetic tests, historical measurements and new inference.
- Keep generated logs, local environments, credentials, raw model responses and third-party benchmark assets out of submissions.
- Include appropriate provenance for borrowed or generated material and retain applicable attribution notices. Review generated changes before submission.
- Contributions are submitted under the project's Apache-2.0 license unless explicitly agreed otherwise. Submit only material you have the right to share under those terms.
- Follow `release-files.json` when adding public files. Source archives and wheels are checked against that policy in CI.

For sensitive reports use the [security reporting process](SECURITY.md).
