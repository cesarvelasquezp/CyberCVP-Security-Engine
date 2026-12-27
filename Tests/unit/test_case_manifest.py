"""Offline tests: metadata from harmless synthetic bytes only."""
import hashlib
import json
from datetime import datetime
import unittest
from unittest.mock import patch
from uuid import uuid4

from cybercvp.case_manifest import CaseManifest


def record(data=b"synthetic lab evidence", **changes):
    result = {
        "evidence_id": str(uuid4()),
        "filename": "not-exported.txt",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "file_type": "UNKNOWN",
        "registered_at": "2026-12-20T17:00:00+00:00",
    }
    result.update(changes)
    return result


class CaseTests(unittest.TestCase):
    def setUp(self):
        self.case = CaseManifest("LAB-001", "analyst-01")
        self.data = record()
        self.eid = self.case.register_evidence(self.data, "sample-01", "analyst-01")

    def verify(self):
        return self.case.verify_evidence(self.eid, record(), "analyst-01")

    def test_create_and_register(self):
        output = self.case.export()
        self.assertEqual(output["schema_version"], "1.0")
        self.assertEqual(output["scope"], "synthetic-lab")
        self.assertEqual(output["evidence"][0]["verification_status"], "registered")
        self.assertEqual(len(output["events"]), 2)

    def test_verify_same_content(self):
        self.assertEqual(self.verify(), "verified")
        self.assertEqual(self.case.export()["evidence"][0]["sha256"], self.data["sha256"])

    def test_changed_content(self):
        self.assertEqual(self.case.verify_evidence(self.eid, record(b"other content"), "a"), "altered")
        self.assertTrue(self.case.export()["evidence"][0]["integrity_alert"])
        self.assertEqual(self.case.export()["evidence"][0]["sha256"], self.data["sha256"])

    def test_single_byte_change_same_size(self):
        original = b"synthetic lab evidence"
        modified = b"S" + original[1:]
        self.assertEqual(len(original), len(modified))
        self.assertEqual(
            self.case.verify_evidence(self.eid, record(modified), "a"), "altered"
        )
        event = self.case.export()["events"][-1]
        self.assertEqual(event["observed_size_bytes"], self.data["size_bytes"])
        self.assertNotEqual(event["observed_sha256"], self.data["sha256"])

    def test_invalid_observation_never_logs_raw_values(self):
        token = "SYNTHETIC_INVALID_METADATA"
        self.assertEqual(self.case.verify_evidence(
            self.eid, {"sha256": token}, "a"
        ), "inconclusive")
        self.assertNotIn(token, json.dumps(self.case.export()))

    def test_changed_size_alone(self):
        self.assertEqual(self.case.verify_evidence(self.eid, record(size_bytes=1), "a"), "altered")

    def test_unavailable(self):
        self.assertEqual(self.case.verify_evidence(self.eid, None, "a"), "inconclusive")

    def test_bad_fresh_record(self):
        self.verify()
        self.case.review("reviewer-01")
        self.assertEqual(self.case.verify_evidence(self.eid, {"sha256": "garbage"}, "a"), "inconclusive")
        self.assertFalse(self.case.export()["reviewed"])

    def test_file_type_disagree(self):
        self.assertEqual(self.case.verify_evidence(self.eid, record(file_type="PDF"), "a"), "inconclusive")

    def test_recover_inconclusive(self):
        self.case.verify_evidence(self.eid, None, "a")
        self.verify()
        self.case.review("reviewer")
        self.case.close("reviewer")
        self.assertEqual(self.case.export()["status"], "closed")

    def test_integrity_alert_not_erased_by_matching_retry(self):
        self.case.verify_evidence(self.eid, record(b"changed"), "a")
        self.verify()
        with self.assertRaisesRegex(ValueError, "integrity alert"):
            self.case.review("reviewer")
        self.assertTrue(self.case.export()["evidence"][0]["integrity_alert"])

    def test_close_without_review(self):
        self.verify()
        with self.assertRaisesRegex(ValueError, "review"):
            self.case.close("a")

    def test_review_before_verification(self):
        with self.assertRaisesRegex(ValueError, "successful"):
            self.case.review("a")

    def test_empty_case(self):
        with self.assertRaisesRegex(ValueError, "without evidence"):
            CaseManifest("EMPTY", "a").review("a")

    def test_happy_path(self):
        self.verify()
        self.case.review("reviewer-01")
        self.case.close("reviewer-01")
        exported = self.case.export()
        self.assertEqual(exported["status"], "closed")
        self.assertTrue(exported["reviewed"])
        self.assertEqual([e["action"] for e in exported["events"]], [
            "case_created", "evidence_registered", "evidence_verification", "case_reviewed", "case_closed"
        ])
        self.assertEqual(json.loads(json.dumps(exported)), exported)

    def test_review_invalidated_by_check(self):
        self.verify()
        self.case.review("reviewer")
        self.verify()
        self.assertFalse(self.case.export()["reviewed"])

    def test_review_invalidated_by_new_entry(self):
        self.verify()
        self.case.review("reviewer")
        self.case.register_evidence(record(), "second", "a")
        self.assertFalse(self.case.export()["reviewed"])

    def test_closed_case_rejects_mutations(self):
        self.verify()
        self.case.review("reviewer")
        self.case.close("reviewer")
        before = self.case.export()
        for operation in (
            lambda: self.case.register_evidence(record(), "late", "a"),
            lambda: self.verify(),
            lambda: self.case.review("a"),
            lambda: self.case.close("a"),
        ):
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "closed"):
                operation()
        self.assertEqual(before, self.case.export())

    def test_duplicate_evidence_rejected_without_change(self):
        before = self.case.export()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.case.register_evidence(self.data, "dup", "a")
        self.assertEqual(before, self.case.export())

    def test_unknown_evidence_rejected(self):
        before = self.case.export()
        with self.assertRaisesRegex(ValueError, "Unknown"):
            self.case.verify_evidence(str(uuid4()), record(), "a")
        self.assertEqual(before, self.case.export())

    def test_bad_hash_size_uuid_and_time(self):
        before = self.case.export()
        for overrides in (
            {"sha256": "bad"}, {"sha256": "A" * 64}, {"size_bytes": True},
            {"size_bytes": -1}, {"size_bytes": 1 << 63}, {"evidence_id": "abc"},
            {"registered_at": "2026-12-20T12:00:00-05:00"},
            {"registered_at": "2026-12-20T17:00:00"},
            {"file_type": "../../bad"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.case.register_evidence(record(**overrides), "test", "a")
        self.assertEqual(before, self.case.export())

    def test_missing_fields(self):
        rec = record()
        del rec["sha256"]
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.case.register_evidence(rec, "sample", "a")

    def test_reject_path_and_control_characters_in_labels(self):
        for label in ("", "../private", "a/b", "a\\b", "a\nlog", "a" * 65):
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.case.register_evidence(record(), label, "a")
            with self.subTest(actor=label), self.assertRaises(ValueError):
                self.case.verify_evidence(self.eid, record(), label)

    def test_omits_raw_filename_and_extra_metadata(self):
        rec = record(filename="/private/path/example.txt", credential="SYNTHETIC_PLACEHOLDER")
        self.case.register_evidence(rec, "sample-02", "a")
        encoded = json.dumps(self.case.export())
        self.assertNotIn("/private/path", encoded)
        self.assertNotIn("SYNTHETIC_PLACEHOLDER", encoded)

    def test_export_independent(self):
        snapshot = self.case.export()
        snapshot["events"][0]["actor"] = "modified"
        snapshot["evidence"][0]["sha256"] = "modified"
        self.assertNotEqual(snapshot, self.case.export())

    def test_input_independent(self):
        expected = self.data["sha256"]
        self.data["sha256"] = "0" * 64
        self.assertEqual(self.case.export()["evidence"][0]["sha256"], expected)

    def test_audit_utc_and_sequence(self):
        self.verify()
        events = self.case.export()["events"]
        self.assertEqual([e["sequence"] for e in events], [1, 2, 3])
        for event in events:
            self.assertEqual(datetime.fromisoformat(event["timestamp_utc"]).utcoffset().total_seconds(), 0)

    def test_evidence_limit(self):
        before = self.case.export()
        with patch("cybercvp.case_manifest.MAX_EVIDENCE", 1), self.assertRaisesRegex(ValueError, "Evidence limit"):
            self.case.register_evidence(record(), "second", "a")
        self.assertEqual(before, self.case.export())

    def test_restore_reviewed_and_closed(self):
        self.verify()
        self.case.review("reviewer")
        self.case.close("reviewer")
        state = self.case.export()
        self.assertEqual(CaseManifest.restore(state).export(), state)

    def test_restore_all_verification_outcomes(self):
        self.case.verify_evidence(self.eid, None, "a")
        self.case.verify_evidence(self.eid, {}, "a")
        self.case.verify_evidence(self.eid, record(file_type="PDF"), "a")
        self.case.verify_evidence(self.eid, record(b"changed"), "a")
        self.verify()
        self.case.register_evidence(record(), "second", "a")
        state = self.case.export()
        self.assertEqual(CaseManifest.restore(state).export(), state)

    def test_restore_rejects_modified_derived_state(self):
        for modify in (
            lambda s: s.update(schema_version="2.0"),
            lambda s: s.update(status="closed"),
            lambda s: s.update(reviewed=1),
            lambda s: s["events"][0].update(sequence=2),
            lambda s: s["events"][0].update(timestamp_utc="invalid"),
            lambda s: s["events"][1].update(action="unknown"),
            lambda s: s["evidence"][0].update(sha256="invalid"),
            lambda s: s["evidence"].append(s["evidence"][0]),
            lambda s: s["evidence"][0].update(verification_status="verified"),
            lambda s: s["events"].clear(),
            lambda s: s.update(secret="SYNTHETIC_PLACEHOLDER"),
        ):
            with self.subTest(modify=modify):
                snapshot = self.case.export()
                modify(snapshot)
                with self.assertRaisesRegex(ValueError, "Invalid or inconsistent"):
                    CaseManifest.restore(snapshot)

    def test_reject_malformed_and_noncanonical_identifiers_and_records(self):
        before = self.case.export()
        for bad_id in ("x" * 36, "ABCDEF01-1234-4567-89AB-ABCDEF012345"):
            with self.subTest(bad_id=bad_id), self.assertRaisesRegex(ValueError, "Invalid identifier"):
                self.case.register_evidence(record(evidence_id=bad_id), "sample", "a")
        for value in (None, [], "synthetic"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "Invalid evidence record"):
                self.case.register_evidence(value, "sample", "a")
        with self.assertRaisesRegex(ValueError, "Invalid registration timestamp"):
            self.case.register_evidence(record(registered_at="2026-99-99T17:00:00+00:00"), "sample", "a")
        self.assertEqual(self.case.export(), before)

    def test_restore_rejects_invalid_record_and_event_shapes(self):
        for modify in (
            lambda s: s["evidence"].__setitem__(0, []),
            lambda s: s["events"].__setitem__(0, []),
            lambda s: s["events"][0].update(action="evidence_registered"),
            lambda s: s["events"][0].update(engine_version="different"),
            lambda s: s["events"].__setitem__(1, []),
            lambda s: s.update(events={}),
            lambda s: s.update(evidence={}),
        ):
            with self.subTest(modify=modify):
                snapshot = self.case.export()
                modify(snapshot)
                with self.assertRaisesRegex(ValueError, "Invalid or inconsistent"):
                    CaseManifest.restore(snapshot)
        self.assertEqual(CaseManifest.restore(self.case.export()).export(), self.case.export())

    def test_case_creation_respects_event_capacity(self):
        with patch("cybercvp.case_manifest.MAX_EVENTS", 0):
            with self.assertRaisesRegex(ValueError, "Audit event limit"):
                CaseManifest("LAB-NEW", "analyst")

    def test_event_limit_no_mutation(self):
        before = self.case.export()
        with patch("cybercvp.case_manifest.MAX_EVENTS", 2), self.assertRaisesRegex(ValueError, "event limit"):
            self.verify()
        self.assertEqual(before, self.case.export())


if __name__ == "__main__":
    unittest.main()
