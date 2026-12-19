"""Unit tests for controlled YARA integration."""

import subprocess
import hashlib
import os
from contextlib import contextmanager
from pathlib import Path

import pytest

from cybercvp import yara_engine


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"synthetic content")
    return path


@pytest.fixture(autouse=True)
def approved_rule(tmp_path, monkeypatch):
    rule = tmp_path / "approved.yar"
    rule.write_text("rule Test { condition: true }")
    monkeypatch.setattr(yara_engine, "RULE_PATH", rule)
    monkeypatch.setattr(
        yara_engine, "RULE_SHA256",
        hashlib.sha256(rule.read_bytes()).hexdigest(),
    )


def test_positive_match(sample, monkeypatch):
    def run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0], 0,
            stdout=f"Test {args[0][-1]}\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", run)

    result = yara_engine.scan_file(sample)

    assert result["matched"] is True
    assert result["match_count"] == 1
    assert result["matches"] == ["Test"]


def test_negative_match(sample, monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0], 0, stdout="", stderr=""
        ),
    )

    result = yara_engine.scan_file(sample)

    assert result["matched"] is False
    assert result["match_count"] == 0


def test_missing_file(tmp_path):
    with pytest.raises(ValueError):
        yara_engine.scan_file(tmp_path / "missing.bin")


def test_directory(tmp_path):
    with pytest.raises(ValueError):
        yara_engine.scan_file(tmp_path)


def test_symbolic_link(sample, tmp_path):
    link = tmp_path / "link.bin"
    link.symlink_to(sample)

    with pytest.raises(ValueError):
        yara_engine.scan_file(link)


def test_size_limit(sample, monkeypatch):
    monkeypatch.setattr(
        yara_engine, "MAX_FILE_SIZE", 1
    )

    with pytest.raises(ValueError):
        yara_engine.scan_file(sample)


def test_timeout(sample, monkeypatch):
    def run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 15)

    monkeypatch.setattr(subprocess, "run", run)

    with pytest.raises(RuntimeError, match="timed out"):
        yara_engine.scan_file(sample)


def test_engine_failure(sample, monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0], 1, stdout="", stderr="error"
        ),
    )

    with pytest.raises(RuntimeError, match="scan failed"):
        yara_engine.scan_file(sample)


def test_engine_unavailable(sample, monkeypatch):
    def run(*args, **kwargs):
        raise FileNotFoundError()

    monkeypatch.setattr(subprocess, "run", run)

    with pytest.raises(RuntimeError, match="unavailable"):
        yara_engine.scan_file(sample)


def test_safe_execution(sample, monkeypatch):
    def run(args, **kwargs):
        assert args[0] == "/usr/bin/yara"
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 15

        return subprocess.CompletedProcess(
            args, 0, stdout="", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", run)

    yara_engine.scan_file(sample)


def test_missing_rule(sample, tmp_path, monkeypatch):
    monkeypatch.setattr(
        yara_engine, "RULE_PATH",
        tmp_path / "missing.yar"
    )

    with pytest.raises(RuntimeError):
        yara_engine.scan_file(sample)


def test_unexpected_output(sample, monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0], 0, stdout="invalid output", stderr=""
        ),
    )

    with pytest.raises(RuntimeError):
        yara_engine.scan_file(sample)


def test_parent_symlink(sample, tmp_path):
    directory = tmp_path / "folder"
    directory.mkdir()
    original = directory / "sample.bin"
    original.write_bytes(sample.read_bytes())
    link = tmp_path / "linked"
    link.symlink_to(directory, target_is_directory=True)
    with pytest.raises(ValueError):
        yara_engine.scan_file(link / original.name)


def test_fifo(tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with pytest.raises(ValueError):
        yara_engine.scan_file(pipe)


def test_parent_traversal(sample):
    path = sample.parent / ".." / sample.parent.name / sample.name
    with pytest.raises(ValueError):
        yara_engine.scan_file(path)


def test_rule_integrity_failure(sample, monkeypatch):
    yara_engine.RULE_PATH.write_text("rule Modified { condition: true }")
    def forbidden(*args, **kwargs):
        pytest.fail("YARA must not execute with a modified rule")
    monkeypatch.setattr(subprocess, "run", forbidden)
    with pytest.raises(RuntimeError, match="integrity"):
        yara_engine.scan_file(sample)


def test_rule_symlink(sample, tmp_path, monkeypatch):
    link = tmp_path / "linked.yar"
    link.symlink_to(yara_engine.RULE_PATH)
    monkeypatch.setattr(yara_engine, "RULE_PATH", link)
    with pytest.raises(RuntimeError, match="unavailable"):
        yara_engine.scan_file(sample)


def test_private_snapshot_and_cleanup(sample, monkeypatch):
    captured = {}
    original_content = sample.read_bytes()
    rule_content = yara_engine.RULE_PATH.read_bytes()

    def run(args, **kwargs):
        target = Path(args[-1])
        rule = Path(args[-2])
        captured["directory"] = target.parent
        assert target != sample.resolve()
        assert target.parent == rule.parent
        assert target.parent.stat().st_mode & 0o777 == 0o700
        sample.write_bytes(b"new original content")
        assert target.read_bytes() == original_content
        assert rule.read_bytes() == rule_content
        return subprocess.CompletedProcess(
            args, 0, stdout=f"Test {target}\n", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", run)
    result = yara_engine.scan_file(sample)
    assert result["filename"] == sample.name
    assert result["matches"] == ["Test"]
    assert not captured["directory"].exists()


def test_snapshot_cleanup_on_timeout(sample, monkeypatch):
    captured = {}

    def run(args, **kwargs):
        captured["directory"] = Path(args[-1]).parent
        raise subprocess.TimeoutExpired(args, 15)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(RuntimeError, match="timed out"):
        yara_engine.scan_file(sample)
    assert not captured["directory"].exists()


def test_source_change_during_snapshot(sample, monkeypatch):
    original_open = yara_engine.open_regular_file

    @contextmanager
    def changing_open(path):
        with original_open(path) as stream:
            yield stream
            if Path(path) == sample:
                with sample.open("ab") as output:
                    output.write(b"changed")

    def forbidden(*args, **kwargs):
        pytest.fail("YARA must not execute after source changes during copy")

    monkeypatch.setattr(yara_engine, "open_regular_file", changing_open)
    monkeypatch.setattr(subprocess, "run", forbidden)
    with pytest.raises(RuntimeError, match="changed"):
        yara_engine.scan_file(sample)


def test_exact_size_limit(sample, monkeypatch):
    monkeypatch.setattr(yara_engine, "MAX_FILE_SIZE", sample.stat().st_size)
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0], 0, stdout="", stderr=""
        ),
    )
    assert yara_engine.scan_file(sample)["matched"] is False
