"""Defensive integration and CLI tests using only synthetic local files."""
from contextlib import redirect_stderr, redirect_stdout
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from cybercvp.case_manifest import CaseManifest
from cybercvp.case_store import (
    CaseStore, DB_NAME, _case_sql_authorizer, _configure_native_defenses,
)
from cybercvp.cli import main
from cybercvp.evidence import register_evidence
from cybercvp.integrity import _hash_stream


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / "store"
        self.directory.mkdir(mode=0o700)
        self.sample = self.root / "sample.bin"
        self.sample.write_bytes(b"synthetic file data")
        self.cid = self.create_case()

    def create_case(self):
        with CaseStore(self.directory, allow_create=True) as store:
            return store.create(CaseManifest("LAB-001", "analyst"))

    def add_sample(self):
        with CaseStore(self.directory) as store:
            return store.add_file(self.cid, self.sample, "sample", "analyst")

    def get(self):
        with CaseStore(self.directory) as store:
            return store.show(self.cid)

    def test_persistent_full_workflow(self):
        before = self.sample.stat()
        eid = self.add_sample()
        with CaseStore(self.directory) as store:
            self.assertEqual(store.verify_file(self.cid, eid, self.sample, "analyst"), "verified")
        with CaseStore(self.directory) as store:
            store.review(self.cid, "reviewer")
        with CaseStore(self.directory) as store:
            store.close(self.cid, "reviewer")
        state = self.get()
        self.assertEqual(state["status"], "closed")
        entry = state["evidence"][0]
        self.assertEqual(entry["sha256"], hashlib.sha256(b"synthetic file data").hexdigest())
        self.assertNotIn(str(self.root), json.dumps(state))
        self.assertNotIn("sample.bin", json.dumps(state))
        self.assertEqual(self.sample.read_bytes(), b"synthetic file data")
        self.assertEqual(before.st_mtime_ns, self.sample.stat().st_mtime_ns)

    def test_mismatch_then_restore_keeps_alert(self):
        eid = self.add_sample()
        self.sample.write_bytes(b"Synthetic file data")
        with CaseStore(self.directory) as store:
            self.assertEqual(store.verify_file(self.cid, eid, self.sample, "analyst"), "altered")
        self.sample.write_bytes(b"synthetic file data")
        with CaseStore(self.directory) as store:
            self.assertEqual(store.verify_file(self.cid, eid, self.sample, "analyst"), "verified")
            with self.assertRaisesRegex(ValueError, "integrity alert"):
                store.review(self.cid, "reviewer")
        self.assertTrue(self.get()["evidence"][0]["integrity_alert"])

    def test_missing_file_verification_invalidates_review(self):
        eid = self.add_sample()
        with CaseStore(self.directory) as store:
            store.verify_file(self.cid, eid, self.sample, "analyst")
            store.review(self.cid, "reviewer")
        self.sample.unlink()
        with CaseStore(self.directory) as store:
            self.assertEqual(store.verify_file(self.cid, eid, self.sample, "analyst"), "inconclusive")
            with self.assertRaises(ValueError):
                store.close(self.cid, "reviewer")
        self.assertFalse(self.get()["reviewed"])

    def test_reject_unsafe_file_sources(self):
        link = self.root / "link"
        link.symlink_to(self.sample)
        directory_link = self.root / "parent_link"
        directory_link.symlink_to(self.root, target_is_directory=True)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        before = self.get()
        for unsafe in (link, directory_link / self.sample.name, fifo, self.root,
                       self.root / ".." / self.root.name / self.sample.name,
                       self.directory / DB_NAME, self.root / "missing"):
            with self.subTest(unsafe=unsafe), CaseStore(self.directory) as store:
                with self.assertRaises((ValueError, OSError, RuntimeError)):
                    store.add_file(self.cid, unsafe, "bad", "analyst")
        self.assertEqual(before, self.get())

    def test_reject_oversized_file_before_registering(self):
        before = self.get()
        with patch("cybercvp.case_store.MAX_EVIDENCE_BYTES", 3), CaseStore(self.directory) as store:
            with self.assertRaisesRegex(ValueError, "byte limit"):
                store.add_file(self.cid, self.sample, "large", "a")
        self.assertEqual(before, self.get())

    def test_bounded_hash_checks_prefix_and_stream(self):
        self.assertEqual(register_evidence(self.sample, max_bytes=1024)["sha256"], hashlib.sha256(self.sample.read_bytes()).hexdigest())
        for data, prefix, limit in ((b"abc", b"", 2), (b"", b"abc", 2)):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "byte limit"):
                _hash_stream(io.BytesIO(data), prefix=prefix, max_bytes=limit)
        with self.assertRaises(ValueError):
            register_evidence(self.sample, max_bytes=True)
        with self.assertRaises(ValueError):
            _hash_stream(io.BytesIO(b""), max_bytes=-1)
        empty = self.root / "empty"
        empty.touch()
        self.assertEqual(register_evidence(empty, max_bytes=0)["size_bytes"], 0)

    def test_rejected_operation_rolls_back(self):
        before = self.get()
        with CaseStore(self.directory) as store:
            with patch.object(store, "_save", side_effect=sqlite3.OperationalError("simulated failure")):
                with self.assertRaises(sqlite3.OperationalError):
                    store.add_file(self.cid, self.sample, "sample", "analyst")
        self.assertEqual(before, self.get())

    def test_failed_sql_update_rolls_back(self):
        before = self.get()
        with CaseStore(self.directory) as store:
            original = store._save
            def fail_after_update(case):
                original(case)
                raise RuntimeError("simulated failure after update")
            with patch.object(store, "_save", side_effect=fail_after_update), self.assertRaises(RuntimeError):
                store.add_file(self.cid, self.sample, "sample", "analyst")
        self.assertEqual(before, self.get())

    def test_closed_case_no_mutations(self):
        eid = self.add_sample()
        with CaseStore(self.directory) as store:
            store.verify_file(self.cid, eid, self.sample, "analyst")
            store.review(self.cid, "reviewer")
            store.close(self.cid, "reviewer")
        before = self.get()
        with CaseStore(self.directory) as store:
            for fn in (lambda: store.add_file(self.cid, self.sample, "late", "a"),
                       lambda: store.verify_file(self.cid, eid, self.sample, "a"),
                       lambda: store.review(self.cid, "a"),
                       lambda: store.close(self.cid, "a")):
                with self.subTest(fn=fn), self.assertRaisesRegex(ValueError, "closed"):
                    fn()
        self.assertEqual(before, self.get())

    def test_unknown_ids_fail_before_file_read(self):
        with CaseStore(self.directory) as store, patch.object(store, "_observe") as observe:
            with self.assertRaisesRegex(ValueError, "Unknown case"):
                store.add_file(str(uuid4()), self.sample, "sample", "a")
            with self.assertRaisesRegex(ValueError, "Unknown evidence"):
                store.verify_file(self.cid, str(uuid4()), self.sample, "a")
            observe.assert_not_called()

    def test_multiple_cases_isolated(self):
        other = self.create_case()
        self.assertNotEqual(other, self.cid)
        self.add_sample()
        with CaseStore(self.directory) as store:
            self.assertEqual(store.show(other)["evidence"], [])
        self.assertEqual(len(self.get()["evidence"]), 1)
        with CaseStore(self.directory) as store:
            self.assertEqual(store.list_ids(), sorted([self.cid, other]))

    def test_case_count_limit(self):
        with CaseStore(self.directory) as store, patch("cybercvp.case_store.MAX_CASES", 1):
            with self.assertRaisesRegex(ValueError, "count limit"):
                store.create(CaseManifest("SECOND", "a"))

    def test_snapshot_size_limit_rolls_back(self):
        before = self.get()
        with CaseStore(self.directory) as store, patch("cybercvp.case_store.MAX_SNAPSHOT_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "stored case manifest"):
                store.add_file(self.cid, self.sample, "sample", "a")
        self.assertEqual(before, self.get())

    def test_tampered_snapshot_is_rejected(self):
        state = self.get()
        state["status"] = "closed"
        with sqlite3.connect(self.directory / DB_NAME) as db:
            db.execute("UPDATE cases SET snapshot=? WHERE case_id=?", (json.dumps(state), self.cid))
        with CaseStore(self.directory) as store, self.assertRaisesRegex(ValueError, "Invalid stored"):
            store.show(self.cid)

    def test_invalid_store_schema_rejected(self):
        with sqlite3.connect(self.directory / DB_NAME) as db:
            db.execute("CREATE TABLE unexpected (x INTEGER)")
        with self.assertRaisesRegex(ValueError, "schema"):
            with CaseStore(self.directory):
                self.fail("unexpected schema accepted")

    def test_private_modes(self):
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.directory / DB_NAME).stat().st_mode), 0o600)
        self.directory.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "0700"):
            with CaseStore(self.directory):
                self.fail("public directory accepted")
        self.directory.chmod(0o700)
        (self.directory / DB_NAME).chmod(0o644)
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            with CaseStore(self.directory):
                self.fail("public database accepted")

    def test_symlink_store_and_database_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(OSError):
            with CaseStore(alias):
                self.fail("symlink accepted")
        other = self.root / "other"
        other.mkdir(mode=0o700)
        (other / DB_NAME).symlink_to(self.directory / DB_NAME)
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            with CaseStore(other):
                self.fail("symlink db accepted")

    def test_hardlinked_database_refused(self):
        os.link(self.directory / DB_NAME, self.root / "db-hardlink")
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            with CaseStore(self.directory):
                self.fail("hardlink accepted")

    def test_unprotected_writable_ancestor_refused(self):
        parent = self.root / "shared"
        parent.mkdir(mode=0o700)
        child = parent / "private"
        child.mkdir(mode=0o700)
        parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "ancestor"):
            with CaseStore(child, allow_create=True):
                self.fail("unprotected writable ancestor accepted")
        self.assertFalse((child / DB_NAME).exists())

    def test_nonempty_and_missing_store_refused(self):
        new = self.root / "new"
        new.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "does not exist"):
            with CaseStore(new):
                self.fail("implicit creation")
        self.assertFalse((new / DB_NAME).exists())
        (new / "unrelated.txt").write_text("synthetic")
        with self.assertRaisesRegex(ValueError, "dedicated"):
            with CaseStore(new, allow_create=True):
                self.fail("non-dedicated store accepted")
        self.assertFalse((new / DB_NAME).exists())

    def test_cli_separate_process_workflow(self):
        # Each operation uses an independent process/connection.
        def invoke(*args, expected=0):
            proc = subprocess.run(
                [sys.executable, "-m", "cybercvp.cli", "case", "--store", str(self.directory), *args],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(proc.returncode, expected, proc.stderr)
            return proc.stdout
        created = json.loads(invoke("create", "--label", "CLI", "--actor", "a"))
        cid = created["case_id"]
        eid = json.loads(invoke("add", cid, str(self.sample), "--name", "sample", "--actor", "a"))["evidence_id"]
        self.assertEqual(json.loads(invoke("verify", cid, eid, str(self.sample), "--actor", "a"))["status"], "verified")
        invoke("review", cid, "--actor", "reviewer")
        invoke("close", cid, "--actor", "reviewer")
        self.assertIn(cid, json.loads(invoke("list"))["case_ids"])
        state = json.loads(invoke("show", cid))
        self.assertEqual(state["status"], "closed")
        rows = list(csv.DictReader(io.StringIO(invoke("show", cid, "--format", "csv"))))
        self.assertEqual(rows[0]["evidence_id"], eid)

    def test_cli_inprocess_full_workflow(self):
        # Exercise the public parser and dispatch in the coverage process,
        # while retaining the separate-process workflow regression above.
        def invoke(*args, expected=0):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                result = main(["case", "--store", str(self.directory), *args])
            self.assertEqual(result, expected, err.getvalue())
            self.assertEqual(err.getvalue(), "")
            return out.getvalue()

        created = json.loads(invoke("create", "--label", "CLI-COVERAGE", "--actor", "analyst"))
        cid = created["case_id"]
        self.assertEqual(created["status"], "open")
        self.assertIn(cid, json.loads(invoke("list"))["case_ids"])
        empty_csv = csv.DictReader(io.StringIO(invoke("show", cid, "--format", "csv")))
        self.assertIn("sha256", empty_csv.fieldnames)
        self.assertEqual(list(empty_csv), [])
        added = json.loads(invoke("add", cid, str(self.sample), "--name", "sample", "--actor", "analyst"))
        eid = added["evidence_id"]
        self.assertEqual(added, {"case_id": cid, "evidence_id": eid, "status": "registered"})
        verified = json.loads(invoke("verify", cid, eid, str(self.sample), "--actor", "analyst"))
        self.assertEqual(verified, {"case_id": cid, "evidence_id": eid, "status": "verified"})
        self.assertEqual(json.loads(invoke("review", cid, "--actor", "reviewer")),
                         {"case_id": cid, "reviewed": True})
        self.assertEqual(json.loads(invoke("close", cid, "--actor", "reviewer")),
                         {"case_id": cid, "status": "closed"})
        state = json.loads(invoke("show", cid, "--format", "json"))
        self.assertEqual(state["status"], "closed")
        self.assertTrue(state["reviewed"])
        rows = list(csv.DictReader(io.StringIO(invoke("show", cid, "--format", "csv"))))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["case_id"], cid)
        self.assertEqual(rows[0]["evidence_id"], eid)
        self.assertEqual(rows[0]["logical_name"], "sample")
        self.assertEqual(rows[0]["verification_status"], "verified")
        self.assertEqual(rows[0]["sha256"], hashlib.sha256(self.sample.read_bytes()).hexdigest())
        self.assertEqual(int(rows[0]["size_bytes"]), self.sample.stat().st_size)
        self.assertEqual(rows[0]["integrity_alert"], "False")
        self.assertNotIn(str(self.root), json.dumps(state))
        self.assertNotIn(self.sample.name, json.dumps(state))

    def test_cli_corrupt_database_returns_generic_error(self):
        other = self.root / "corrupt"
        other.mkdir(mode=0o700)
        db = other / DB_NAME
        db.write_bytes(b"synthetic invalid SQLite file")
        db.chmod(0o600)
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            result = main(["case", "--store", str(other), "list"])
        self.assertEqual(result, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "Error: case operation failed or store unavailable\n")
        self.assertEqual(db.read_bytes(), b"synthetic invalid SQLite file")

    def test_store_rejects_parent_traversal_and_orphan_journal(self):
        with self.assertRaisesRegex(ValueError, "Parent traversal"):
            with CaseStore(self.root / ".." / self.root.name / "store"):
                self.fail("parent traversal accepted")
        other = self.root / "orphan"
        other.mkdir(mode=0o700)
        journal = other / (DB_NAME + "-journal")
        journal.write_bytes(b"synthetic orphan")
        journal.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "Unexpected journal"):
            with CaseStore(other, allow_create=True):
                self.fail("orphan journal accepted")
        self.assertFalse((other / DB_NAME).exists())

    def test_store_rejects_unsupported_application_and_schema_version(self):
        db_path = self.directory / DB_NAME
        for pragma in ("application_id", "user_version"):
            with self.subTest(pragma=pragma):
                with sqlite3.connect(db_path) as db:
                    original = db.execute(f"PRAGMA {pragma}").fetchone()[0]
                    db.execute(f"PRAGMA {pragma}=0")
                try:
                    with self.assertRaisesRegex(ValueError, "Unexpected case-store schema"):
                        with CaseStore(self.directory):
                            self.fail("unsupported database accepted")
                finally:
                    with sqlite3.connect(db_path) as db:
                        db.execute(f"PRAGMA {pragma}={original}")
        self.assertEqual(self.get()["case_id"], self.cid)

    def test_store_rejects_unsupported_journal_mode(self):
        # SQLite WAL persists in the header after the last connection closes;
        # the store must not silently switch to a different journal policy.
        db_path = self.directory / DB_NAME
        db = sqlite3.connect(db_path)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        finally:
            db.close()
        self.assertEqual(set(os.listdir(self.directory)), {DB_NAME})
        with self.assertRaisesRegex(ValueError, "Unexpected SQLite journal mode"):
            with CaseStore(self.directory):
                self.fail("unsupported journal mode accepted")

    def test_reject_consistent_snapshot_under_wrong_id_or_noncanonical_encoding(self):
        state = self.get()
        db_path = self.directory / DB_NAME
        with sqlite3.connect(db_path) as db:
            original = db.execute("SELECT snapshot FROM cases WHERE case_id=?", (self.cid,)).fetchone()[0]
        foreign = json.loads(original)
        foreign["case_id"] = str(uuid4())
        for raw in (json.dumps(foreign, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
                    json.dumps(state, indent=2)):
            with self.subTest(raw=raw):
                with sqlite3.connect(db_path) as db:
                    db.execute("UPDATE cases SET snapshot=? WHERE case_id=?", (raw, self.cid))
                with CaseStore(self.directory) as store, self.assertRaisesRegex(ValueError, "Invalid stored case manifest"):
                    store.show(self.cid)
        with sqlite3.connect(db_path) as db:
            db.execute("UPDATE cases SET snapshot=? WHERE case_id=?", (original, self.cid))
        self.assertEqual(self.get(), state)

    def test_storage_limit_on_create_and_list(self):
        new = CaseManifest("SECOND", "analyst")
        with CaseStore(self.directory) as store:
            with patch("cybercvp.case_store.MAX_SNAPSHOT_BYTES", 1):
                with self.assertRaisesRegex(ValueError, "manifest exceeds storage limit"):
                    store.create(new)
            self.assertEqual(store.list_ids(), [self.cid])
            second = store.create(new)
            with patch("cybercvp.case_store.MAX_CASES", 1):
                with self.assertRaisesRegex(ValueError, "Case count exceeds store limit"):
                    store.list_ids()
            self.assertEqual(store.list_ids(), sorted([self.cid, second]))

    def test_sqlite_update_of_missing_case_fails_and_rolls_back(self):
        before = self.get()
        missing = CaseManifest("MISSING", "analyst")
        with CaseStore(self.directory) as store:
            with self.assertRaisesRegex(ValueError, "Case update failed"):
                with store._transaction():
                    # Fault injection via an authorized update followed by an
                    # update affecting zero rows. DELETE is now prohibited.
                    store._connection().execute(
                        "UPDATE cases SET snapshot=? WHERE case_id=?",
                        ("synthetic invalid snapshot", self.cid),
                    )
                    store._save(missing)
        self.assertEqual(self.get(), before)

    def test_sql_authorizer_denies_unneeded_operations(self):
        before = self.get()
        with CaseStore(self.directory) as store:
            db = store._connection()
            statements = (
                ("DELETE FROM cases WHERE case_id=?", (self.cid,)),
                ("UPDATE cases SET case_id=? WHERE case_id=?", (str(uuid4()), self.cid)),
                ("CREATE TABLE extra (x INTEGER)", ()),
                ("CREATE VIRTUAL TABLE lab_fts USING fts5(x)", ()),
                ("ATTACH DATABASE ':memory:' AS other", ()),
                ("PRAGMA trusted_schema=ON", ()),
                ("PRAGMA writable_schema=ON", ()),
                ("SELECT load_extension(?)", ("synthetic-nonexistent-extension",)),
                ("SELECT random()", ()),
                ("SELECT name FROM sqlite_master", ()),
                ("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<2) SELECT x FROM n", ()),
            )
            for statement, params in statements:
                with self.subTest(statement=statement):
                    with self.assertRaises(sqlite3.DatabaseError):
                        db.execute(statement, params).fetchall()
            self.assertEqual(db.execute("SELECT count(case_id) FROM cases").fetchone(), (1,))
            self.assertEqual(store.show(self.cid), before)
        self.assertEqual(self.get(), before)
        self.assertEqual(set(os.listdir(self.directory)), {DB_NAME})

    def test_native_sqlite_defenses_when_available(self):
        with CaseStore(self.directory) as store:
            db = store._connection()
            if hasattr(db, "getconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
                self.assertTrue(db.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE))
            if hasattr(db, "getconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION"):
                self.assertFalse(db.getconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION))
            # The SQL authorization gate is mandatory even on Python 3.10/3.11.
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("PRAGMA journal_mode=WAL")
            self.assertEqual(store.show(self.cid)["status"], "open")

    def test_native_config_failure_is_not_ignored(self):
        class Connection:
            def enable_load_extension(self, enabled):
                self.extension_enabled = enabled

            def setconfig(self, option, enabled):
                pass

            def getconfig(self, option):
                return False

        db = Connection()
        with patch.object(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", 1010, create=True):
            with self.assertRaisesRegex(ValueError, "native defense configuration failed"):
                _configure_native_defenses(db)
        self.assertFalse(db.extension_enabled)

    def test_authorizer_denies_indirect_or_unknown_operations(self):
        self.assertEqual(
            _case_sql_authorizer(sqlite3.SQLITE_READ, "cases", "snapshot", "main", "lab_view"),
            sqlite3.SQLITE_DENY,
        )
        self.assertEqual(
            _case_sql_authorizer(sqlite3.SQLITE_READ, "cases", "snapshot", "temp", None),
            sqlite3.SQLITE_DENY,
        )
        self.assertEqual(
            _case_sql_authorizer(-1, None, None, None, None),
            sqlite3.SQLITE_DENY,
        )
        # Simulate a Python build without the optional native configuration API.
        _configure_native_defenses(object())

    def test_dev1_case_reopens_and_preserves_history_in_dev2(self):
        state = self.get()
        state["engine_version"] = "0.2.0.dev1"
        for event in state["events"]:
            event["engine_version"] = "0.2.0.dev1"
        raw = json.dumps(state, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        db = sqlite3.connect(self.directory / DB_NAME)
        try:
            db.execute("UPDATE cases SET snapshot=? WHERE case_id=?", (raw, self.cid))
            db.commit()
        finally:
            db.close()
        self.assertEqual(self.get(), state)
        eid = self.add_sample()
        after = self.get()
        self.assertEqual(after["events"][0], state["events"][0])
        self.assertEqual(after["engine_version"], "0.2.0.dev1")
        self.assertEqual(after["events"][-1]["engine_version"], "0.2.0.dev2")
        self.assertEqual(after["evidence"][0]["evidence_id"], eid)

    def test_cli_mismatch_and_unavailable_exit_codes(self):
        eid = self.add_sample()
        args = ["case", "--store", str(self.directory), "verify", self.cid, eid, str(self.sample), "--actor", "a"]
        self.sample.write_bytes(b"changed")
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "altered")
        self.sample.unlink()
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 2)
        self.assertEqual(json.loads(out.getvalue())["status"], "inconclusive")

    def test_cli_rejected_store_no_path_in_error(self):
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["case", "--store", str(self.root / "not-present"),
                                   "create", "--label", "LAB", "--actor", "a"]), 2)
        self.assertNotIn(str(self.root), err.getvalue())
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["case", "--store", str(self.directory),
                                   "create", "--label", "../path", "--actor", "a"]), 2)
        self.assertNotIn("../path", err.getvalue())

    def test_store_rejects_use_after_close(self):
        with CaseStore(self.directory) as store:
            with self.assertRaisesRegex(RuntimeError, "already open"):
                store.__enter__()
        with self.assertRaisesRegex(RuntimeError, "not open"):
            store.show(self.cid)


if __name__ == "__main__":
    unittest.main()
