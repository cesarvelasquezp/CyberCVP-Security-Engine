# Changelog

## 0.2.0.dev1 - Unpublished development candidate (2026-12-27)

- Added a versioned case manifest with explicit review and closure,
  persistent local SQLite store, bounded fresh evidence observations,
  metadata-only JSON/CSV export and integrity-alert handling.
- Preserved existing hash, verify, identify, evidence, report and YARA
  commands; reused original checked read-only file access and hashing.
- Added synthetic unit and integration tests and a preliminary
  risk-control traceability record. No new runtime package dependencies.
- Candidate has not passed the full release gate; historical 0.1.0
  test and coverage results are not attributed to the new code.

## 0.1.0 - Development checkpoint (2026-12-18)

This is a reviewed development checkpoint and initial public release
candidate, not an announced tagged release.

### Added

- Local Python command-line interface for hashing, integrity verification,
  file identification, structured evidence records and JSON reports.
- Defensive read-only file access and file-change checks integrated into
  evidence processing.
- Controlled YARA Classic scanning using private bounded snapshots and a
  digest-pinned synthetic rule.
- Local wheel packaging and an installed command-line entry point.
- Exact parity test for the canonical and packaged synthetic rule.
- Deny-by-default publication policy and documented security validation.
- Apache-2.0 chosen for original engine components; explicit licensing scope
  and package license metadata added after the recorded build.

### Validated

- 121 automated tests passed after adding defensive boundary regression
  tests; rounded combined statement and branch coverage reached 99%.
- No leaks reported by the two recorded Gitleaks checks.
- 151 Semgrep rules applied to nine Python source files, with no findings.
- Complete wheel built locally, installed in a temporary virtual
  environment and used to detect the synthetic marker outside the checkout.
- Public-only GitHub Actions validation configured; the remote Python
  compatibility matrix is pending execution.

These observations have the limits described in the
[security validation record](Documentation/Security/Security_Validation.md).

### Pending

Remote CI execution, final licensed candidate package validation, public
reporting arrangements, a tagged release and external adoption.
