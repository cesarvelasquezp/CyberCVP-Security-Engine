# Publication policy

This independently prepared Security Engine candidate uses a
deny-by-default Git allowlist. Only the reviewed source, original tests,
the approved synthetic rule, package configuration, licensing documents,
the CI workflow and selected project documentation are intended for
review.

Never commit original evidence, network captures, memory or disk images,
malware samples, passwords, credentials, private keys, confidential or
personal information, unreviewed reports, external tools or exploit
payloads. Use harmless synthetic inputs for demonstrations and tests.

Before a commit or release, review the exact staged paths, run the
automated tests, scan the candidate for secrets and review the applicable
static analysis results. Automated results are bounded evidence, not a
substitute for human review.

Do not import a private repository's history or unreviewed files. The maintainer has approved the selected original documentation and public
distribution of this independent candidate. Any expansion of its file set
requires another review.
