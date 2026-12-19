# Contributing to CyberCVP

CyberCVP welcomes review of defensive file analysis, evidence handling,
automated tests, documentation and maintainability. Use GitHub issues
for sanitized feedback and pull requests for proposed changes.

## Scope

Only work on owned or explicitly authorized files and synthetic fixtures.
Do not include original evidence, malware samples, captures, credentials,
private data, exploit payloads or external tooling in a contribution.
Contributions should support the defensive scope documented in the README.

## Proposed contribution workflow

1. Describe the proposed improvement and its acceptance criteria.
2. Create a focused branch from the reviewed development baseline.
3. Keep changes minimal and include regression tests with harmless data.
4. Run the existing suite and review the changes before staging.
5. Inspect the staged file list and run the applicable security checks.
6. Request maintainer review; do not bypass the publication allowlist.

Run from the repository root:

```bash
PYTHONPATH=src python3 -m pytest -q Tests
git diff --check
```

The current development environment uses Linux and YARA Classic. New
runtime dependencies, detection rules, external commands and permission
changes require deliberate review. Keep documentation and release metadata
consistent with verified behavior.

For suspected security issues, follow [SECURITY.md](SECURITY.md) rather
than posting sensitive details in a public issue.

The original engine code, tests, synthetic rule and selected original
project documentation fall under the [approved Apache-2.0 scope](LICENSE_SCOPE.md).
Submit only material that you have the right to contribute.
