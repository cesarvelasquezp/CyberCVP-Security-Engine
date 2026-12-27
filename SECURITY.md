# Security Policy

## Supported development version

CyberCVP 0.1.0 is the initial public development pre-release; the
0.2.0.dev1 checkpoint was integrated through pull request #3, and the
unreleased 0.2.0.dev2 SQLite hardening candidate is under review. All are
development-stage local defensive analysis engines,
not a hardened sandbox or a certified forensic acquisition system.

Security improvements are prioritized for the reviewed current development
branch. There is no published support term or response-time guarantee.

## Reporting a suspected security issue

Please avoid public disclosure of secrets, original evidence, exploit
payloads or identifiable personal data.

If private vulnerability reporting has been enabled on this GitHub
repository, use that mechanism. Otherwise contact the maintainer
through an established private communication channel. A dedicated private reporting channel should be confirmed before a tagged
release.

A useful report contains the version, operating system, affected
component, observed behavior, impact, and a minimal **harmless synthetic**
test case or sanitized evidence. Avoid testing systems or data you are
not authorized to analyze.

The maintainer will review the report, assess impact and coordinate a
fix and regression test where appropriate. Affected details should remain
private until the issue has been assessed and a disclosure approach agreed.

## Defensive boundaries

For scope, safe I/O limitations, synthetic YARA controls and observed
automated checks, see the
[security validation record](Documentation/Security/Security_Validation.md)
and [publication policy](Documentation/Security/Publication_Policy.md).

Case handling limits and the new local storage trust model are documented
in [Case security](Documentation/Security/Case_Security.md).

The connection-level SQL restrictions are defense in depth. They do not
patch SQLite, protect against already trusted same-user processes or
make untrusted database imports safe. Keep the system SQLite updated.
