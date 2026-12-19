# Scope and trust boundaries

## Protected assets

The review workflow concerns agent instructions, package contents, local data and credentials, and the consistency of content between inspection and activation.

## Boundaries

Skill publishers control their package contents. Text and images are untrusted evidence, not instructions to the scanner. The configured model endpoint is an explicit data-processing boundary. Reports and reference snapshots must be protected by the consuming application.

The scanner checks instruction-risk patterns, image-related instructions, file replacement, supported-resource coverage and inspection failures. It inventories the package before and after analysis; scan-bound snapshot export checks the hash again. Optional signatures use a caller-supplied trusted public key for verification.

## Application responsibilities

- Approve the endpoints that may receive package text and images.
- Review findings and incomplete coverage before activation.
- Keep reference snapshots and keys separate from untrusted content.
- Verify the exact content supplied to the application and provide its runtime isolation.

Arbitrary binary malware analysis, dynamic Skill execution, publisher identity infrastructure and proof of harmless behavior are outside this tool's scope. Animated/multiframe content and unsupported resources require further review. POSIX no-follow reads are platform-specific; the Windows smoke test covers installation and the text/integrity workflow.
