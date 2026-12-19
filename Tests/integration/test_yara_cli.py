"""CyberCVP YARA CLI integration tests."""

import json
from pathlib import Path

import pytest

from cybercvp.cli import main


@pytest.fixture
def yara_available():
    if not Path("/usr/bin/yara").is_file():
        pytest.skip("YARA Classic unavailable")


def test_scan_positive(tmp_path, capsys, yara_available):
    sample = tmp_path / "positive.txt"
    sample.write_bytes(b"CYBERCVP_SYNTHETIC_TEST_001")

    assert main(["scan", str(sample)]) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["matched"] is True
    assert result["match_count"] == 1
    assert result["matches"] == ["CyberCVP_Synthetic_Test"]


def test_scan_negative(tmp_path, capsys, yara_available):
    sample = tmp_path / "negative.txt"
    sample.write_bytes(b"Harmless content")

    assert main(["scan", str(sample)]) == 0

    result = json.loads(capsys.readouterr().out)

    assert result["matched"] is False
    assert result["match_count"] == 0
    assert result["matches"] == []


def test_scan_missing_file(tmp_path, capsys):
    sample = tmp_path / "missing.txt"

    assert main(["scan", str(sample)]) == 2
    assert "Error" in capsys.readouterr().err


def test_scan_preserves_file(
    tmp_path, capsys, yara_available
):
    sample = tmp_path / "sample.txt"
    content = b"CYBERCVP_SYNTHETIC_TEST_001"
    sample.write_bytes(content)

    before = sample.stat()

    assert main(["scan", str(sample)]) == 0

    assert sample.read_bytes() == content
    assert sample.stat().st_mtime_ns == before.st_mtime_ns
