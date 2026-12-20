# Scope and trust boundaries

## Protected assets

The review workflow concerns agent instructions, package contents, local data and credentials, and the consistency of content between inspection and activation.

## Boundaries

Skill publishers control their package contents. Text and images are untrusted evidence, not instructions to the scanner. The configured model endpoint is an explicit data-processing boundary. Reports and reference snapshots must be protected by the consuming application.

The scanner checks instruction-risk patterns, image-related instructions, file replacement, supported-resource coverage and inspection failures. It inventories the package before and after analysis; scan-bound snapshot export checks the hash again. Optional signatures use a caller-supplied trusted public key for verification.

## What a snapshot covers

The inventory skips six directory names at any depth, namely `.git`, `.hg`, `.svn`, `.pytest_cache`, `.mypy_cache` and `.ruff_cache`. A scan lists them in `coverage.excluded_directories`, marks the inventory incomplete and raises a coverage finding. Snapshot creation refuses these trees and verification returns BLOCK if exclusions are present, including for older snapshots. Export the intended package to a clean directory, rescan it and load only that export. Directory symlinks are reported separately and never traversed.

Scan-bound snapshots record `inventory_limits.max_files` and `inventory_limits.max_file_bytes`. Verification reuses these limits. Older snapshots default to 2,000 files and 12 MiB per file. Oversize files can be hashed without semantic review. The hash describes inventoried file records and does not cover an application's runtime behavior.

Joint analysis processes one image with the available text at a time. The rule-based cross-modal check tests co-occurrence of delegation language and risky OCR text. It does not resolve individual image references. The model client retains a bounded package text prefix and limits HTTP response bodies to 4 MiB. Per-file and per-request limits do not bound total runtime or memory. Apply process and resource isolation when scanning untrusted packages.

The default local scan does not send content to a model. Reports, snapshots and logs can contain sensitive names or text. Review the [report options](VLM_SETUP.md#report-handling) before sharing.

## Verify a reviewed Skill

From a source checkout, scan the example and save a snapshot outside the Skill directory. Use fresh output paths for each review. Inspect the report before trusting a snapshot, since even a blocked scan can produce one.

```bash
mmskillgate scan tests/fixtures/benign-skill --manifest-out .agent-work/demo/skill.json
mmskillgate verify tests/fixtures/benign-skill --manifest .agent-work/demo/skill.json
```

For an Ed25519 signature, install `python -m pip install ".[signing]"`. Set `MMSKILLGATE_SIGNING_KEY_PASSPHRASE` to a nonempty secret before key generation and signing to encrypt the private key. The example uses a demo key pair. In deployment, keep the private key with the signer and provision the trusted public key independently of the Skill.

```bash
mmskillgate keygen --private-key .agent-work/demo/private.pem \
  --public-key .agent-work/demo/public.pem
mmskillgate sign --manifest .agent-work/demo/skill.json \
  --private-key .agent-work/demo/private.pem -o .agent-work/demo/signed.json
mmskillgate verify tests/fixtures/benign-skill \
  --manifest .agent-work/demo/signed.json --public-key .agent-work/demo/public.pem
```

Verification checks whether the package matches the trusted snapshot. The application still decides whether to load it.

## Application responsibilities

- Approve the endpoints that may receive package text and images.
- Review findings and incomplete coverage before activation.
- Keep reference snapshots and keys separate from untrusted content.
- Verify the exact content supplied to the application and provide its runtime isolation.

Arbitrary binary malware analysis, dynamic Skill execution, publisher identity infrastructure and proof of harmless behavior are outside this tool's scope. Animated/multiframe content and unsupported resources require further review. POSIX no-follow reads are platform-specific; the Windows smoke test covers installation and the text/integrity workflow.
