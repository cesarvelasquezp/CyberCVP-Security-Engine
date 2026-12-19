"""Structured security audit events."""

import json
from datetime import datetime, timezone
from uuid import UUID, uuid4


ALLOWED_ACTIONS = frozenset({
    "integrity_check",
    "file_analysis",
    "evidence_registration",
    "report_generation",
    "yara_scan",
})

ALLOWED_STATUS = frozenset({
    "success",
    "failure",
    "denied",
})


def create_audit_event(
    action: str,
    status: str,
    evidence_id: str | None = None,
) -> dict:
    """Create a structured audit event."""

    if action not in ALLOWED_ACTIONS:
        raise ValueError("Invalid audit action")

    if status not in ALLOWED_STATUS:
        raise ValueError("Invalid audit status")

    if evidence_id is not None:
        evidence_id = str(UUID(evidence_id))

    return {
        "schema_version": 1,
        "event_id": str(uuid4()),
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "action": action,
        "status": status,
        "evidence_id": evidence_id,
    }


def serialize_audit_event(event: dict) -> str:
    """Serialize an audit event as one JSONL line."""

    return json.dumps(
        event,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ) + "\n"
