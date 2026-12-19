"""Controlled YARA Classic integration on checked private snapshots."""

import hashlib
import hmac
import os
import re
import subprocess
import tempfile
from pathlib import Path

from .safe_io import open_regular_file

YARA_BINARY = "/usr/bin/yara"

# The installation includes a reviewed copy of the canonical rule.
RULE_PATH = (
    Path(__file__).resolve().parent
    / "rules"
    / "cybercvp_test.yar"
)
RULE_SHA256 = "eccf5c31f662cd79541c8d27579eafa590522e7a8f0d040ff99cf64e19da6b29"
TIMEOUT_SECONDS = 15
MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_RULE_SIZE = 64 * 1024


def _snapshot_file(source: Path, destination: Path, limit: int) -> None:
    """Copy a checked regular file, rejecting size changes and unsafe paths."""
    with open_regular_file(source) as stream:
        if os.fstat(stream.fileno()).st_size > limit:
            raise ValueError("File exceeds scan size limit")
        total = 0
        with destination.open("xb") as output:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise ValueError("File exceeds scan size limit")
                output.write(chunk)


def _snapshot_rule(destination: Path) -> None:
    """Accept only the exact bundled synthetic rule approved in source."""
    try:
        with open_regular_file(RULE_PATH) as stream:
            data = stream.read(MAX_RULE_SIZE + 1)
    except (ValueError, RuntimeError, OSError) as exc:
        raise RuntimeError("Approved YARA rule unavailable or changed") from exc
    if len(data) > MAX_RULE_SIZE:
        raise RuntimeError("Approved YARA rule exceeds size limit")
    digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(digest, RULE_SHA256):
        raise RuntimeError("Approved YARA rule integrity verification failed")
    destination.write_bytes(data)


def scan_file(file_path: str | Path) -> dict:
    """Scan a checked snapshot of an authorized file with the bundled rule."""
    path = Path(file_path)
    with tempfile.TemporaryDirectory(prefix="cybercvp-yara-") as directory:
        workspace = Path(directory).absolute()
        target = workspace / "sample.bin"
        rule = workspace / "approved.yar"

        _snapshot_file(path, target, MAX_FILE_SIZE)
        _snapshot_rule(rule)

        try:
            result = subprocess.run(
                [
                    YARA_BINARY,
                    "-a", "10",
                    str(rule),
                    str(target),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=TIMEOUT_SECONDS,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("YARA scan timed out") from exc
        except OSError as exc:
            raise RuntimeError("YARA unavailable") from exc

        if result.returncode != 0:
            raise RuntimeError("YARA scan failed")

        matches = []
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            rule_name, separator, scanned_path = line.partition(" ")
            if (
                not separator
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", rule_name)
                or scanned_path != str(target)
            ):
                raise RuntimeError("Unexpected YARA output")
            matches.append(rule_name)

    return {
        "engine": "YARA Classic",
        "rule_set": "synthetic_validation",
        "filename": path.name,
        "matched": bool(matches),
        "match_count": len(matches),
        "matches": matches,
    }
