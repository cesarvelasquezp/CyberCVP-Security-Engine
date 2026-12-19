"""Tests for the CyberCVP command-line interface."""

import json

import pytest

from cybercvp import __version__
from cybercvp.cli import main


EXPECTED = (
    "ba7816bf8f01cfea414140de5dae2223"
    "b00361a396177a9cb410ff61f20015ad"
)


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"abc")
    return str(path)


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--help"])

    assert result.value.code == 0
    assert "CyberCVP" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--version"])

    assert result.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_cli_hash(sample, capsys):
    assert main(["hash", sample]) == 0
    assert capsys.readouterr().out.strip() == EXPECTED


def test_cli_verify(sample, capsys):
    assert main(["verify", sample, EXPECTED]) == 0
    assert capsys.readouterr().out.strip() == "MATCH"


def test_cli_mismatch(sample, capsys):
    assert main(["verify", sample, "0" * 64]) == 1
    assert capsys.readouterr().out.strip() == "MISMATCH"


def test_cli_identify(sample, capsys):
    assert main(["identify", sample]) == 0
    assert capsys.readouterr().out.strip() == "UNKNOWN"


def test_cli_evidence(sample, capsys):
    assert main(["evidence", sample]) == 0

    record = json.loads(capsys.readouterr().out)
    assert record["sha256"] == EXPECTED


def test_cli_report(sample, capsys):
    assert main(["report", sample]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["evidence"]["sha256"] == EXPECTED


def test_cli_missing_file(tmp_path, capsys):
    path = str(tmp_path / "missing.bin")

    assert main(["hash", path]) == 2
    assert "Error" in capsys.readouterr().err


def test_cli_invalid_hash(sample, capsys):
    assert main(["verify", sample, "invalid"]) == 2
    assert "Error" in capsys.readouterr().err


def test_cli_no_command():
    with pytest.raises(SystemExit) as result:
        main([])

    assert result.value.code == 2


def test_cli_unknown_command():
    with pytest.raises(SystemExit) as result:
        main(["unknown"])

    assert result.value.code == 2
