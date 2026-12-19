"""Structured digital evidence reports."""

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from . import __version__
from .evidence import register_evidence
from .audit import create_audit_event


def generate_report(file_path: str | Path) -> dict:
    """Generate a report for an authorized file."""

    evidence = register_evidence(file_path)

    event = create_audit_event(
        "evidence_registration",
        "success",
        evidence["evidence_id"],
    )

    return {
        "schema_version": 1,
        "report_id": str(uuid4()),
        "engine": "CyberCVP Security Engine",
        "engine_version": __version__,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "evidence": evidence,
        "audit_events": [event],
    }


def serialize_report(report: dict) -> str:
    """Serialize a report as formatted JSON."""

    return json.dumps(
        report,
        indent=2,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
    ) + "\n"
