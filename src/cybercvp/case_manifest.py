"""Versioned case state and evidence manifest.

Consumes metadata from the existing defensive register_evidence interface.
No file I/O, network, subprocess, persistence or identity authentication.
Persistence and authorized local file acquisition are provided by case_store.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hmac
import re
from uuid import UUID, uuid4

from . import __version__

SCHEMA_VERSION = "1.0"
MAX_EVIDENCE = 1000
MAX_EVENTS = 10000
MAX_SIZE = (1 << 63) - 1
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_TYPE = re.compile(r"[A-Z0-9][A-Z0-9_+-]{0,31}\Z")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _label(value: object, field: str) -> str:
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise ValueError(f"Invalid {field}; use a short non-sensitive identifier")
    if value in (".", ".."):
        raise ValueError(f"Invalid {field}")
    return value


def _uuid(value: object) -> str:
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("Invalid identifier")
    try:
        parsed = UUID(value)
    except ValueError:
        raise ValueError("Invalid identifier") from None
    if str(parsed) != value:
        raise ValueError("Invalid identifier")
    return value


def _utc(value: object) -> str:
    if not isinstance(value, str) or len(value) > 40 or "T" not in value:
        raise ValueError("Invalid registration timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Invalid registration timestamp") from None
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("Registration timestamp must be UTC")
    return parsed.isoformat()


@dataclass(frozen=True)
class _Record:
    evidence_id: str
    sha256: str
    size_bytes: int
    file_type: str
    source_registered_at: str

    @classmethod
    def parse(cls, value: object) -> _Record:
        # Never copy arbitrary source metadata (paths, names, notes, etc.).
        if type(value) is not dict:
            raise ValueError("Invalid evidence record")
        try:
            evidence_id = _uuid(value["evidence_id"])
            digest = value["sha256"]
            size = value["size_bytes"]
            file_type = value["file_type"]
            registered_at = _utc(value["registered_at"])
        except KeyError:
            raise ValueError("Incomplete evidence record") from None
        if not isinstance(digest, str) or not _HASH.fullmatch(digest):
            raise ValueError("Invalid SHA-256")
        if type(size) is not int or not 0 <= size <= MAX_SIZE:
            raise ValueError("Invalid evidence size")
        if not isinstance(file_type, str) or not _TYPE.fullmatch(file_type):
            raise ValueError("Invalid file type")
        return cls(evidence_id, digest, size, file_type, registered_at)


@dataclass
class _Entry:
    record: _Record
    logical_name: str
    status: str = "registered"
    integrity_alert: bool = False


class CaseManifest:
    """Explicit transitions; callers supply already-authorized metadata.

    Actor and logical_name are declared labels, not authenticated identities.
    The in-memory state is not thread-safe or tamper-evident.
    """

    def __init__(self, label: str, actor: str):
        self._label = _label(label, "case label")
        actor = _label(actor, "actor")
        self._case_id = str(uuid4())
        self._engine_version = __version__
        self._entries: dict[str, _Entry] = {}
        self._events: list[dict] = []
        self._closed = False
        self._reviewed = False
        self._append("case_created", actor)

    @property
    def case_id(self) -> str:
        return self._case_id

    def _check_open(self) -> None:
        if self._closed:
            raise ValueError("Case is closed")
        if len(self._events) >= MAX_EVENTS:
            raise ValueError("Audit event limit reached")

    def _append(self, action: str, actor: str, **details: object) -> None:
        if len(self._events) >= MAX_EVENTS:
            raise ValueError("Audit event limit reached")
        self._events.append({
            "sequence": len(self._events) + 1,
            "action": action,
            "actor": actor,
            "timestamp_utc": _now(),
            "engine_version": __version__,
            **details,
        })

    def register_evidence(self, record: dict, logical_name: str, actor: str) -> str:
        self._check_open()
        actor = _label(actor, "actor")
        logical_name = _label(logical_name, "logical name")
        parsed = _Record.parse(record)
        if parsed.evidence_id in self._entries:
            raise ValueError("Duplicate evidence_id")
        if len(self._entries) >= MAX_EVIDENCE:
            raise ValueError("Evidence limit reached")
        self._append("evidence_registered", actor, evidence_id=parsed.evidence_id)
        self._entries[parsed.evidence_id] = _Entry(parsed, logical_name)
        self._reviewed = False
        return parsed.evidence_id

    def verify_evidence(self, evidence_id: str, observed: dict | None, actor: str) -> str:
        """Compare a fresh trusted-engine observation with registered metadata.

        None means unavailable. Invalid input yields inconclusive, not success.
        A mismatch latches an integrity alert and blocks case closure.
        """
        self._check_open()
        actor = _label(actor, "actor")
        evidence_id = _uuid(evidence_id)
        if evidence_id not in self._entries:
            raise ValueError("Unknown evidence_id")
        entry = self._entries[evidence_id]
        details: dict = {"evidence_id": evidence_id}
        if observed is None:
            status, reason = "inconclusive", "observation_unavailable"
        else:
            try:
                fresh = _Record.parse(observed)
            except ValueError:
                status, reason = "inconclusive", "invalid_observation"
            else:
                details.update(
                    observed_sha256=fresh.sha256, observed_size_bytes=fresh.size_bytes,
                    observed_file_type=fresh.file_type
                )
                same_content = (
                    hmac.compare_digest(entry.record.sha256, fresh.sha256)
                    and entry.record.size_bytes == fresh.size_bytes
                )
                if not same_content:
                    status, reason = "altered", "content_or_size_mismatch"
                elif entry.record.file_type != fresh.file_type:
                    status, reason = "inconclusive", "file_type_disagreement"
                else:
                    status, reason = "verified", "content_and_size_match"
        self._append("evidence_verification", actor, **details, status=status, reason=reason)
        entry.status = status
        entry.integrity_alert = entry.integrity_alert or status == "altered"
        self._reviewed = False
        return status

    def _check_reviewable(self) -> None:
        if not self._entries:
            raise ValueError("Cannot review or close without evidence")
        if any(entry.integrity_alert for entry in self._entries.values()):
            raise ValueError("Unresolved integrity alert; closure blocked")
        if any(entry.status != "verified" for entry in self._entries.values()):
            raise ValueError("All evidence must have a successful current verification")

    def review(self, actor: str) -> None:
        """Record an explicit caller action; not proof of human identity."""
        self._check_open()
        actor = _label(actor, "actor")
        self._check_reviewable()
        self._append("case_reviewed", actor)
        self._reviewed = True

    def close(self, actor: str) -> None:
        self._check_open()
        actor = _label(actor, "actor")
        self._check_reviewable()
        if not self._reviewed:
            raise ValueError("Case needs a current review")
        self._append("case_closed", actor)
        self._closed = True

    def export(self) -> dict:
        """Return an independent JSON-compatible snapshot; no write occurs."""
        return {
            "schema_version": SCHEMA_VERSION,
            "engine_version": self._engine_version,
            "case_id": self._case_id,
            "case_label": self._label,
            "scope": "synthetic-lab",
            "status": "closed" if self._closed else "open",
            "reviewed": self._reviewed,
            "evidence": [
                {
                    "evidence_id": item.record.evidence_id,
                    "logical_name": item.logical_name,
                    "sha256": item.record.sha256,
                    "size_bytes": item.record.size_bytes,
                    "file_type": item.record.file_type,
                    "source_registered_at": item.record.source_registered_at,
                    "verification_status": item.status,
                    "integrity_alert": item.integrity_alert,
                }
                for item in self._entries.values()
            ],
            "events": [event.copy() for event in self._events],
        }

    @classmethod
    def restore(cls, snapshot: dict) -> CaseManifest:
        """Replay a stored snapshot; reject inconsistent or unsupported states.

        Consistency checks do not authenticate a snapshot or prevent a trusted
        local database owner from replacing the entire history.
        """
        try:
            if type(snapshot) is not dict or snapshot["schema_version"] != SCHEMA_VERSION:
                raise ValueError("Unsupported manifest schema")
            events = snapshot["events"]
            records = snapshot["evidence"]
            if (type(events) is not list or not 1 <= len(events) <= MAX_EVENTS
                or type(records) is not list or len(records) > MAX_EVIDENCE):
                raise ValueError("Invalid manifest limits")
            record_map = {}
            for entry in records:
                if type(entry) is not dict:
                    raise ValueError("Invalid manifest record")
                evidence_id = _uuid(entry["evidence_id"])
                if evidence_id in record_map:
                    raise ValueError("Duplicate manifest identifier")
                record_map[evidence_id] = entry
            first = events[0]
            if type(first) is not dict or first["action"] != "case_created":
                raise ValueError("Invalid first event")
            case = cls(snapshot["case_label"], first["actor"])
            case._case_id = _uuid(snapshot["case_id"])
            case._engine_version = _label(snapshot["engine_version"], "engine version")
            case._events[0]["timestamp_utc"] = _utc(first["timestamp_utc"])
            case._events[0]["engine_version"] = _label(first["engine_version"], "engine version")
            if case._events[0]["engine_version"] != case._engine_version:
                raise ValueError("Inconsistent creation version")
            for event in events[1:]:
                if type(event) is not dict:
                    raise ValueError("Invalid manifest event")
                action, actor = event["action"], event["actor"]
                timestamp = _utc(event["timestamp_utc"])
                if action == "evidence_registered":
                    entry = record_map[event["evidence_id"]]
                    case.register_evidence({
                        "evidence_id": entry["evidence_id"],
                        "sha256": entry["sha256"],
                        "size_bytes": entry["size_bytes"],
                        "file_type": entry["file_type"],
                        "registered_at": entry["source_registered_at"],
                    }, entry["logical_name"], actor)
                elif action == "evidence_verification":
                    reason = event["reason"]
                    if reason == "observation_unavailable":
                        observed = None
                    elif reason == "invalid_observation":
                        observed = {}
                    else:
                        observed = {
                            "evidence_id": event["evidence_id"],
                            "sha256": event["observed_sha256"],
                            "size_bytes": event["observed_size_bytes"],
                            "file_type": event["observed_file_type"],
                            "registered_at": timestamp,
                        }
                    case.verify_evidence(event["evidence_id"], observed, actor)
                elif action == "case_reviewed":
                    case.review(actor)
                elif action == "case_closed":
                    case.close(actor)
                else:
                    raise ValueError("Unknown manifest action")
                case._events[-1]["timestamp_utc"] = timestamp
                case._events[-1]["engine_version"] = _label(event["engine_version"], "engine version")
            # Strict JSON comparison distinguishes booleans from integers,
            # rejects extra fields and ensures all derived state matches replay.
            if _canonical_json(case.export()) != _canonical_json(snapshot):
                raise ValueError("Inconsistent manifest state")
            return case
        except (KeyError, TypeError, IndexError, OverflowError, RecursionError, ValueError):
            raise ValueError("Invalid or inconsistent case manifest") from None


def _canonical_json(value: dict) -> str:
    import json
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":"))
