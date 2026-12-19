"""Unit tests for evidence registration."""

from datetime import datetime, timedelta
from uuid import UUID

import pytest

from cybercvp.evidence import register_evidence


def test_evidence_record(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    record = register_evidence(sample)

    assert record["filename"] == "sample.txt"
    assert record["size_bytes"] == 3
    assert record["file_type"] == "UNKNOWN"

    assert record["sha256"] == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_evidence_identifier(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abc")

    first = register_evidence(sample)
    second = register_evidence(sample)

    assert UUID(first["evidence_id"]).version == 4
    assert first["evidence_id"] != second["evidence_id"]


def test_evidence_timestamp(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abc")

    record = register_evidence(sample)
    timestamp = datetime.fromisoformat(
        record["registered_at"]
    )

    assert timestamp.utcoffset() == timedelta(0)


def test_evidence_file_type(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"%PDF-1.7")

    assert register_evidence(sample)["file_type"] == "PDF"


def test_missing_evidence(tmp_path):
    with pytest.raises(ValueError):
        register_evidence(tmp_path / "missing.bin")


def test_directory_evidence(tmp_path):
    with pytest.raises(ValueError):
        register_evidence(tmp_path)


def test_symbolic_link(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"abc")

    link = tmp_path / "link.bin"
    link.symlink_to(sample)

    with pytest.raises(ValueError):
        register_evidence(link)


def test_original_preserved(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"original evidence")

    before = sample.stat()

    register_evidence(sample)

    after = sample.stat()

    assert sample.read_bytes() == b"original evidence"
    assert before.st_mtime_ns == after.st_mtime_ns


def test_concurrent_change(tmp_path, monkeypatch):
    from cybercvp import evidence

    sample = tmp_path / "changing.bin"
    sample.write_bytes(b"original evidence")
    original_identify = evidence.identify_header

    def modify_file(header):
        result = original_identify(header)
        with sample.open("ab") as stream:
            stream.write(b"changed")
        return result

    monkeypatch.setattr(evidence, "identify_header", modify_file)
    with pytest.raises(RuntimeError, match="changed"):
        evidence.register_evidence(sample)
