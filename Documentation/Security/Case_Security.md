# Case manifest and local store — v0.2.0.dev2

Status: unreleased hardening candidate, not an approved stable release.
The preceding dev1 checkpoint was integrated through pull request #3.
The 0.1.0 public artifact remains unchanged. This design adds a local
case workflow to its existing safe I/O, evidence and SHA-256 engine.

## Scope and trust boundaries

- Use authorized, harmless synthetic laboratory files. The engine reads
  one explicit file per add or verify operation; no active scanning,
  execution, network, automatic response or external data transfer.
- Original bytes are never intentionally written or copied by the case
  workflow. Custody records describe metadata and observations, not
  independent acquisition, authenticated source identity or legal custody.
- Store only engine-created case databases in a dedicated local Linux
  directory owned by the current effective user (mode 0700); database
  files must be mode 0600, regular and single-linked. Symbolic-link path
  components and unprotected writable ancestors are refused. Do not use
  a VirtualBox shared folder for the live database, import unknown SQLite
  files or run with elevated privileges.
- SQLite connections use a fixed database name and an open directory
  descriptor, checked schema/application ID, parameterized SQL,
  DELETE journaling and FULL synchronous mode. SQLite may canonicalize
  paths: trust the host, filesystem, current user and checked ancestors.
  The controls do not isolate privileged actors, same-UID processes or
  malicious OS/library behavior.
- After fixed schema validation, a mandatory connection authorizer permits
  only required case-table operations, reads of the two known columns,
  count/length functions and transaction control. It denies other SQL,
  including schema changes, deletion, case-ID updates, extension loading,
  virtual tables, attachments, PRAGMA changes and triggers/views. This
  is connection-level defense in depth, not a general SQL sandbox.
- Native extension loading is disabled where exposed by Python. The
  native defensive and extension-loading configuration flags are checked
  when available; failure to apply an exposed flag aborts connection setup.
  On builds lacking these flags, the SQL authorizer and existing
  trusted_schema restriction remain mandatory. Schema version 1 is unchanged.
- Each write uses BEGIN IMMEDIATE and either commits the whole case or
  rolls back on failure. The stored JSON is revalidated by state-machine
  replay at read and before save. This detects inconsistent state, not
  a deliberately replaced, internally consistent history.
- A re-observation uses the original checked file reader, not an
  operator-supplied digest. Bound input to 64 MiB per add/verify; a
  mismatch in hash or size latches an integrity alert. Unavailability,
  invalid observation or type disagreement is inconclusive; successful
  verification never silently clears an earlier integrity alert.
- Logical case/evidence and actor labels are non-sensitive identifiers.
  No original filename, absolute path, raw bytes or extra record fields
  are stored in the case manifest. Actors are declared, not authenticated.
  UTC times and engine version are recorded, not independently attested.
- A review is an explicit action and must be current; a subsequent add
  or verify invalidates it. Closure requires all current observations
  verified and no unresolved integrity alert, not live monitoring or
  evidence authentication.
- Exports are JSON snapshot (full events and metadata) or CSV evidence
  rows to stdout. No arbitrary output-file write is provided. If saving
  output, use a private path and avoid overwriting originals.

## Risk and control traceability (preliminary)

The references below are thematic mappings to our adopted security
framework, not clause-by-clause compliance, formal certification,
assurance of evidentiary admissibility or a full organizational SGSI.

| ID | Risk / design control | Reference | Verification in this increment |
| --- | --- | --- | --- |
| CVP-C01 | Unsafe file access / existing safe_io, bounded reads | ISO/IEC 27037, 27002 | test_reject_unsafe_file_sources, test_bounded_hash_checks_prefix_and_stream |
| CVP-C02 | Altered content / fresh SHA-256 and size comparison, alert latch | ISO/IEC 27037, 27042 | test_single_byte_change_same_size, test_mismatch_then_restore_keeps_alert |
| CVP-C03 | Unsupported result / inconclusive blocks closure | ISO/IEC 27041, 27043 | test_missing_file_verification_invalidates_review |
| CVP-C04 | Unauthorized file exposure / owner-only store, path restrictions, minimal labels | ISO/IEC 27002, 27701 | test_private_modes, test_symlink_store_and_database_refused, test_hardlinked_database_refused, test_omits_raw_filename_and_extra_metadata |
| CVP-C05 | Partial update / transaction and rollback | ISO/IEC 27005, SSDF | test_failed_sql_update_rolls_back, test_rejected_operation_rolls_back |
| CVP-C06 | Inconsistent manifest / schema identity, strict replay | ISO/IEC 27041, 27042 | test_tampered_snapshot_is_rejected, test_invalid_store_schema_rejected |
| CVP-C07 | Unreviewed conclusion / explicit review and closure | ISO/IEC 27035, 27043 | test_closed_case_no_mutations, test_close_without_review |
| CVP-C08 | Resource exhaustion / finite evidence, event, file and snapshot limits | ISO/IEC 27005 | test_evidence_limit, test_event_limit_no_mutation, test_case_count_limit, test_reject_oversized_file_before_registering |
| CVP-C09 | Sensitive export / allowlisted fields, controlled labels | ISO/IEC 27701 | test_cli_separate_process_workflow, test_invalid_observation_never_logs_raw_values |
| CVP-C10 | Release/supply-chain risk / explicit source allowlist, CI and offline package checks | NIST SSDF, OpenSSF | regression, dependency/license/SBOM, static and secret review required before release |
| CVP-C11 | Unneeded SQLite capabilities / connection authorizer, disabled extensions and native defensive flags where supported | ISO/IEC 27002, NIST SSDF | test_sql_authorizer_denies_unneeded_operations, test_native_sqlite_defenses_when_available, test_native_config_failure_is_not_ignored, test_authorizer_denies_indirect_or_unknown_operations |

## Residual risks and release gates

- No cryptographic audit anchor/signature, authenticated operator identity,
  separation of duties, encryption at rest, evidence acquisition/copying,
  recovery procedure, retention/purge policy or multi-user authorization.
  Use synthetic data only. Do not equate SQLite consistency with an
  immutable chain of custody.
- SQLite parses known local databases before the authorizer is installed
  for case operations. The new controls do not eliminate risks in the
  SQLite library, trusted host or database parser. Maintain reviewed
  system dependencies; never import untrusted SQLite databases.
- Live database synchronization and backup/restore remain to be tested;
  store on a trusted local Linux filesystem. Limits reduce worst-case
  usage but not disk exhaustion or performance pressure. Single snapshot
  replay is bounded but has not been benchmarked under large workloads.
- Original evidence may change after a successful observation or closure.
  Verification demonstrates matching observed content only.
- Original CI coverage gate (95%) remains intact. Full regression with
  pytest, YARA, coverage, Semgrep, Gitleaks and Python matrix must be
  run in authorized test environments. Dependency and SBOM review,
  release provenance, review of newly allowlisted files, and explicit
  maintainer approval are required before publication.
- Further integrations (ASVE, SOC/SIEM, SCCE control catalog, AI) remain
  deferred to the agreed roadmap; this matrix is not a second compliance
  engine.
