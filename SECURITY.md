# Security policy

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/Moliptly/MMSkillGate/security/advisories/new) for security-sensitive reports. Include the affected version, environment, a minimal reproduction using synthetic or authorized data, and the observed impact. Keep credentials, private packages and user data out of public Issues.

Ordinary installation and usage problems can be reported through [Issues](https://github.com/Moliptly/MMSkillGate/issues). Reports are reviewed on a best-effort basis; this project does not offer a contractual response SLA.

## Supported versions

Security and compatibility fixes target the latest 0.1.1 alpha. Earlier alphas and archived reproduction wheels are retained for research provenance and should be upgraded for current use. A preview release is intended for review workflows, with application-specific approval before activation.

## Operating boundaries

- The scanner inspects packages without executing their scripts.
- Use only endpoints and packages you are authorized to assess. Model-enabled operations can transmit package text and images.
- Keep snapshots and signing keys outside the package and distribute trusted public keys separately.
- Treat REVIEW and SCAN_FAILED as requiring further action. A signature verifies content integrity, not the intent of its contents.
- Filesystem protections depend on the platform; Windows installation checks do not imply all POSIX safeguards are available.
