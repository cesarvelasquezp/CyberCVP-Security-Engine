# CyberCVP Security Engine

A small, local defensive cybersecurity and digital evidence analysis engine
for Linux. CyberCVP is designed to make authorized file analysis and
evidence processing reproducible without requiring a broader forensic
toolkit or executing unknown samples.

Version 0.1.0 is a **development release candidate**, not a certified
forensic acquisition system or a general-purpose malware scanner.

## Capabilities

| Command | Purpose |
| --- | --- |
| `hash` | Calculate SHA-256 |
| `verify` | Compare a file digest with an expected SHA-256 |
| `identify` | Identify common initial binary signatures |
| `evidence` | Register structured file evidence |
| `report` | Generate a versioned JSON report with an audit event |
| `scan` | Validate the bundled synthetic YARA Classic rule |

The engine uses checked read-only file descriptors, rejects symbolic links
in file path components and parent traversal, and checks for observed file
changes. Evidence registration hashes the same descriptor used to inspect
the file signature. YARA Classic analyzes a bounded private temporary
snapshot using the exact approved rule digest.

The synthetic rule is a reproducible positive/negative validation control,
not evidence of real-world malware detection accuracy.

## Requirements

- Linux. Local validation used Kali Linux, Python 3.14.10, and YARA
  Classic 4.6.0.
- Python 3.10 or newer syntax; broader version compatibility remains
  subject to the configured CI matrix.
- `/usr/bin/yara` for the scan command.
- pytest for the test suite; pip, setuptools >= 77, and wheel for packaging.

## Reproduce the demonstration

From the repository root:

```bash
PYTHONPATH=src python3 -m cybercvp.cli --version
PYTHONPATH=src python3 -m cybercvp.cli --help

demo_dir=$(mktemp -d)
sample="$demo_dir/sample.txt"
printf '%s\n' 'CYBERCVP_SYNTHETIC_TEST_001' > "$sample"

PYTHONPATH=src python3 -m cybercvp.cli identify "$sample"
PYTHONPATH=src python3 -m cybercvp.cli hash "$sample"
expected=$(sha256sum "$sample" | cut -d ' ' -f 1)
PYTHONPATH=src python3 -m cybercvp.cli verify "$sample" "$expected"
PYTHONPATH=src python3 -m cybercvp.cli evidence "$sample"
PYTHONPATH=src python3 -m cybercvp.cli report "$sample"
PYTHONPATH=src python3 -m cybercvp.cli scan "$sample"

rm -- "$sample"
rmdir -- "$demo_dir"
```

The harmless text sample should be identified as `UNKNOWN`, verification
should print `MATCH`, and YARA should report one
`CyberCVP_Synthetic_Test` match. The hash, evidence and report commands
produce the corresponding values or structured output.

Exit codes: 0 success; 1 digest mismatch; 2 invalid input or analysis error.
A YARA scan returning no match can still complete successfully.

### Local package installation

Use a virtual environment rather than modifying the system Python:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/cybercvp --version
```

The package includes only the original reviewed Python components and the
approved synthetic rule; YARA Classic remains an external system dependency.

## Tests and validation

```bash
PYTHONPATH=src python3 -m pytest -q Tests
```

Recorded local development results (2026-12-18):

| Validation | Result |
| --- | --- |
| Automated tests | 121 passed |
| Combined statement and branch coverage | 99% (rounded) |
| Semgrep Python analysis | 151 rules, nine source files, zero findings |
| Gitleaks | No leaks reported in the recorded scoped scans |
| Wheel and installed CLI | Built and validated locally |

These are documented results from a preceding reviewed development
checkpoint. The independent local candidate was also checked: 121 tests
passed in 0.19 seconds and Gitleaks reported no leaks in its directory scan.
The results apply to the measured inputs and do not guarantee comprehensive
security. Re-run CI for each proposed change. The configured public-only workflow tests Python 3.10,
3.12 and 3.14 on Ubuntu with a 95% coverage gate; remote runs are pending.

See the [validation record](Documentation/Security/Security_Validation.md).

## Structure

```text
src/cybercvp/          Python engine and packaged synthetic rule
Tests/                 Unit and integration tests
Detection_Rules/YARA/  Canonical synthetic rule
Documentation/         Architecture and security documentation
.github/workflows/     Reviewed public-only validation workflow
pyproject.toml         Package metadata and installed CLI
```

## Limitations and scope

Safe I/O mitigates common path and file-change risks but is not a
complete filesystem sandbox or immutable evidence system. The engine does
not provide tamper-evident audit storage, signed reports, secure erasure
or broad real-world malware detection. YARA input is limited to 50 MiB,
with a 15-second subprocess timeout. Native Windows compatibility is
unverified. Run only on owned or explicitly authorized files, with
harmless test data.

## Project documentation

- [Architecture](Documentation/Architecture/Architecture.md)
- [Publication policy](Documentation/Security/Publication_Policy.md)
- [Security validation](Documentation/Security/Security_Validation.md)
- [Contributing](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License and project status

The original Security Engine components and selected original project
documentation are licensed under Apache-2.0 as described in
[LICENSE](LICENSE), [NOTICE](NOTICE), and
[LICENSE_SCOPE.md](LICENSE_SCOPE.md).

The maintainer approved public distribution of this independent candidate.
The initial tagged release and remote CI verification remain pending.
The candidate does not incorporate third-party tools, private laboratory
materials or the private repository history. No external program acceptance
or endorsement is claimed.

Maintainer: Cesar Fernando Velasquez Polania.
