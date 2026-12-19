"""Defensive boundary checks using synthetic files and controlled failures."""

from contextlib import contextmanager
from pathlib import Path
import os
import subprocess

import pytest

from cybercvp import safe_io, yara_engine


@pytest.mark.parametrize("path", [Path("."), Path("/")])
def test_reject_directory_roots(path):
    with pytest.raises(ValueError, match="regular file"):
        with safe_io.open_regular_file(path):
            pytest.fail("A directory must not be returned as a regular file")


def test_initial_directory_open_failure(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"synthetic")
    real_open = os.open

    def denied(path, flags, *args, **kwargs):
        if path == "/" and flags & os.O_DIRECTORY:
            raise PermissionError("simulated directory access failure")
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(safe_io.os, "open", denied)
        with pytest.raises(ValueError, match="Cannot safely open"):
            with safe_io.open_regular_file(sample):
                pytest.fail("The unreadable directory must not be accepted")


@pytest.mark.parametrize("condition", ["missing", "different_identity"])
def test_final_directory_entry_check(tmp_path, monkeypatch, condition):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"synthetic")
    other = tmp_path / "different.txt"
    other.write_bytes(b"different harmless input")
    real_stat = os.stat
    other_stat = real_stat(other)

    def final_lookup(path, *args, **kwargs):
        if (
            path == sample.name
            and kwargs.get("dir_fd") is not None
            and kwargs.get("follow_symlinks") is False
        ):
            if condition == "missing":
                raise FileNotFoundError("simulated final lookup failure")
            return other_stat
        return real_stat(path, *args, **kwargs)

    # Simulate a final lookup failure without modifying any real path.
    with monkeypatch.context() as patch:
        patch.setattr(safe_io.os, "stat", final_lookup)
        with pytest.raises(RuntimeError, match="File path changed"):
            with safe_io.open_regular_file(sample) as stream:
                assert stream.read() == b"synthetic"


def test_scan_rejects_oversized_stream(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"a")
    original_open = yara_engine.open_regular_file

    class SyntheticStream:
        def __init__(self, stream):
            self.stream = stream

        def fileno(self):
            return self.stream.fileno()

        def read(self, size):
            return b"synthetic data that exceeds the configured limit"

    @contextmanager
    def simulated_open(path):
        with original_open(path) as stream:
            yield SyntheticStream(stream)

    def forbidden(*args, **kwargs):
        pytest.fail("Scanner must not run when cumulative size exceeds limit")

    monkeypatch.setattr(yara_engine, "MAX_FILE_SIZE", 1)
    monkeypatch.setattr(yara_engine, "open_regular_file", simulated_open)
    monkeypatch.setattr(subprocess, "run", forbidden)

    with pytest.raises(ValueError, match="size limit"):
        yara_engine.scan_file(sample)


def test_rule_size_limit(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"synthetic")

    def forbidden(*args, **kwargs):
        pytest.fail("Scanner must not run with an oversized rule")

    monkeypatch.setattr(yara_engine, "MAX_RULE_SIZE", 1)
    monkeypatch.setattr(subprocess, "run", forbidden)
    with pytest.raises(RuntimeError, match="rule exceeds size limit"):
        yara_engine.scan_file(sample)


def test_scan_ignores_blank_output_lines(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"CYBERCVP_SYNTHETIC_TEST_001")

    def run(args, **kwargs):
        return subprocess.CompletedProcess(
            args, 0,
            stdout=f"  \nCyberCVP_Synthetic_Test {args[-1]}\n\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", run)
    result = yara_engine.scan_file(sample)
    assert result["matched"] is True
    assert result["match_count"] == 1
    assert result["matches"] == ["CyberCVP_Synthetic_Test"]
