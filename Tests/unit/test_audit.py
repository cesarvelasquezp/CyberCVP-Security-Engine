"""Unit tests for structured audit events."""

import json
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import pytest

from cybercvp.audit import (
    create_audit_event,
    serialize_audit_event,
)


def test_audit_event():
    event = create_audit_event(
        "file_analysis", "success"
    )

    assert event["schema_version"] == 1
    assert event["action"] == "file_analysis"
    assert event["status"] == "success"


def test_unique_event_id():
    first = create_audit_event(
        "file_analysis", "success"
    )
    second = create_audit_event(
        "file_analysis", "success"
    )

    assert UUID(first["event_id"]).version == 4
    assert first["event_id"] != second["event_id"]


def test_utc_timestamp():
    event = create_audit_event(
        "file_analysis", "success"
    )

    timestamp = datetime.fromisoformat(
        event["timestamp"]
    )

    assert timestamp.utcoffset() == timedelta(0)


def test_invalid_action():
    with pytest.raises(ValueError):
        create_audit_event("invalid", "success")


def test_invalid_status():
    with pytest.raises(ValueError):
        create_audit_event("file_analysis", "invalid")


def test_evidence_reference():
    evidence_id = str(uuid4())

    event = create_audit_event(
        "evidence_registration",
        "success",
        evidence_id,
    )

    assert event["evidence_id"] == evidence_id


def test_invalid_evidence_id():
    with pytest.raises(ValueError):
        create_audit_event(
            "evidence_registration",
            "success",
            "invalid-id",
        )


def test_jsonl_serialization():
    event = create_audit_event(
        "file_analysis", "success"
    )

    line = serialize_audit_event(event)

    assert line.count("\n") == 1
    assert json.loads(line) == event


def test_failure_event():
    event = create_audit_event(
        "integrity_check", "failure"
    )

    assert event["status"] == "failure"


def test_denied_event():
    event = create_audit_event(
        "yara_scan", "denied"
    )

    assert event["status"] == "denied"
