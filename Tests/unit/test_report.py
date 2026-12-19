"""Unit tests for CyberCVP reports."""

import json
from datetime import datetime, timedelta
from uuid import UUID

import pytest

from cybercvp import __version__
from cybercvp.report import (
    generate_report,
    serialize_report,
)


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"abc")
    return path


def test_report_structure(sample):
    report = generate_report(sample)

    assert report["schema_version"] == 1
    assert report["engine"] == "CyberCVP Security Engine"
    assert report["engine_version"] == __version__


def test_report_identifier(sample):
    first = generate_report(sample)
    second = generate_report(sample)

    assert UUID(first["report_id"]).version == 4
    assert first["report_id"] != second["report_id"]


def test_report_timestamp(sample):
    report = generate_report(sample)

    timestamp = datetime.fromisoformat(
        report["generated_at"]
    )

    assert timestamp.utcoffset() == timedelta(0)


def test_report_evidence(sample):
    evidence = generate_report(sample)["evidence"]

    assert evidence["filename"] == "sample.bin"
    assert evidence["size_bytes"] == 3
    assert evidence["sha256"] == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_report_audit_reference(sample):
    report = generate_report(sample)
    event = report["audit_events"][0]

    assert event["evidence_id"] == (
        report["evidence"]["evidence_id"]
    )
    assert event["status"] == "success"
    assert event["action"] == "evidence_registration"


def test_report_json(sample):
    report = generate_report(sample)
    result = serialize_report(report)

    assert json.loads(result) == report


def test_report_missing_file(tmp_path):
    with pytest.raises(ValueError):
        generate_report(tmp_path / "missing.bin")


def test_report_preserves_original(sample):
    before = sample.stat()

    generate_report(sample)

    assert sample.read_bytes() == b"abc"
    assert sample.stat().st_mtime_ns == before.st_mtime_ns


def test_report_no_absolute_path(sample):
    report = generate_report(sample)

    assert str(sample.parent) not in serialize_report(report)


def test_report_rejects_nan():
    with pytest.raises(ValueError):
        serialize_report({"value": float("nan")})
