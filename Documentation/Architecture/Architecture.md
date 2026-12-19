# Security Engine architecture

## Scope

CyberCVP is a local, defensive Python CLI for authorized file integrity
and evidence processing. It has no autonomous offensive workflow and
does not execute input samples.

```text
Authorized local file
  |
  +-- CLI --> integrity / file_analyzer --> safe_io --> file
  +-- CLI --> evidence ------------------> safe_io --> file
  +-- CLI --> report --------------------> evidence + audit event
  +-- CLI --> yara_engine ---------------> safe_io --> private snapshot
                                               |
                                               +-- pinned synthetic rule
                                               +-- YARA Classic
                                               +-- structured result
```

| Module | Responsibility |
| --- | --- |
| `cli.py` | Argument parsing, output and exit codes |
| `safe_io.py` | Checked regular-file descriptor access and file-change checks |
| `integrity.py` | Streaming SHA-256 and digest comparison |
| `file_analyzer.py` | Signature-based identification |
| `evidence.py` | Evidence ID, file name, size, digest, type and UTC time |
| `audit.py` | Structured audit events |
| `report.py` | Versioned JSON report |
| `yara_engine.py` | Bounded snapshot and rule integrity, controlled scanner and result parsing |

Safe I/O rejects symbolic links in file path components, parent traversal
and non-regular files. Evidence registration uses one descriptor for
signature analysis and the entire digest. Metadata observations and final
directory-entry checks reduce common race risks but do not provide
complete filesystem isolation or security against privileged local actors.

YARA scans a checked private file snapshot through a fixed executable and
argument list, without shell execution. Its synthetic rule has a pinned
SHA-256 digest. The canonical rule and its packaged copy must match
exactly, as verified by a regression test. The input file limit is 50 MiB;
the subprocess timeout is 15 seconds. Temporary snapshots are normally
removed but are not securely erased.

Reports include structured evidence and audit events. The records are not
digitally signed or independently tamper-evident. Signature identification
does not establish that a complete file format is valid.

The engine is intended for authorized local defensive analysis. Broader
compatibility and security validation are ongoing.
