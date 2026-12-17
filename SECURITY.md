# Security & Privacy Policy

## Local-First & Secret-Redacted Escalation
- **Zero-Egress by Default:** Running `diff-guard` in `--mode static` or `--mode local` sends **0 bytes** to external cloud services.
- **Mandatory Pre-Cloud Redaction:** In `--mode hybrid`, `diff-guard` runs deterministic secret scrubbing (`redact_secrets`) on every `HIGH`-risk hunk before any optional cloud API call, replacing detected API keys, AWS keys, GitHub tokens, PEM blocks, and hardcoded credentials with `[REDACTED_SECRET]`.
- **No Telemetry:** `diff-guard` collects zero analytics or crash telemetry.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on the repository rather than opening a public issue.
