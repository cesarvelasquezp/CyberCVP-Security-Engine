"""Local transactional case storage for Linux, under an owner-only directory.

The directory must be dedicated, owned by the current user, mode 0700,
with no symbolic-link path components. The threat model trusts that user and
the host. This is not a tamper-proof forensic archive.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import stat

from .case_manifest import CaseManifest, _canonical_json, _label, _uuid
from .evidence import register_evidence

DB_NAME = "cases.sqlite3"
APPLICATION_ID = 0x43565043  # CVPC
STORE_VERSION = 1
MAX_CASES = 1000
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
_SCHEMA = (
    "CREATE TABLE cases (case_id TEXT PRIMARY KEY NOT NULL, "
    "snapshot TEXT NOT NULL) WITHOUT ROWID"
)


def _configure_native_defenses(db: sqlite3.Connection) -> None:
    """Turn off extension loading and opt into native defenses when exposed.

    Python 3.10/3.11 may not expose setconfig/getconfig; the SQL authorizer
    remains mandatory on every supported version. Do not silently ignore
    a failed configuration when a native option is available.
    """
    if hasattr(db, "enable_load_extension"):
        db.enable_load_extension(False)
    if hasattr(db, "setconfig") and hasattr(db, "getconfig"):
        for name, enabled in (
            ("SQLITE_DBCONFIG_DEFENSIVE", True),
            ("SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION", False),
        ):
            option = getattr(sqlite3, name, None)
            if option is not None:
                db.setconfig(option, enabled)
                if db.getconfig(option) != enabled:
                    raise ValueError("SQLite native defense configuration failed")


def _case_sql_authorizer(action, target, detail, database, source):
    """Allow only the operations required after the known schema is verified.

    SQLite supplies action-specific arguments at statement preparation.
    No statements originating in a trigger or view are permitted. This
    connection-level defense is not a sandbox for arbitrary same-UID code.
    """
    if source is not None:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if database == "main" and target == "cases" and detail in ("case_id", "snapshot"):
            return sqlite3.SQLITE_OK
    elif action == sqlite3.SQLITE_INSERT:
        if database == "main" and target == "cases":
            return sqlite3.SQLITE_OK
    elif action == sqlite3.SQLITE_UPDATE:
        if database == "main" and target == "cases" and detail == "snapshot":
            return sqlite3.SQLITE_OK
    elif action == sqlite3.SQLITE_FUNCTION:
        if detail in ("count", "length"):
            return sqlite3.SQLITE_OK
    elif action == sqlite3.SQLITE_TRANSACTION:
        if target in ("BEGIN", "COMMIT", "ROLLBACK"):
            return sqlite3.SQLITE_OK
    # In particular, deny DDL, DELETE, ATTACH, DETACH, PRAGMA, extensions,
    # FTS/virtual tables, and unrecognized functions or action codes.
    return sqlite3.SQLITE_DENY


def _check_ancestor(fd: int) -> None:
    metadata = os.fstat(fd)
    mode = stat.S_IMODE(metadata.st_mode)
    if metadata.st_uid not in (0, os.geteuid()):
        raise ValueError("Store ancestor has an untrusted owner")
    # Shared sticky directories such as /tmp are allowed; unprotected
    # writable ancestors could allow replacement of the directory path.
    if mode & 0o022 and not mode & stat.S_ISVTX:
        raise ValueError("Store ancestor is writable by other users")


def _open_private_directory(path: Path) -> int:
    if ".." in path.parts:
        raise ValueError("Parent traversal is not allowed")
    absolute = path.absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for component in absolute.parts[1:]:
            _check_ancestor(fd)
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        metadata = os.fstat(fd)
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise ValueError("Store must be owned by this user with mode 0700")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_private_file(fd: int, name: str) -> None:
    metadata = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_nlink != 1
    ):
        raise ValueError("Unsafe store file")


def _check_directory_entries(fd: int) -> set[str]:
    names = set(os.listdir(fd))
    if names - {DB_NAME, DB_NAME + "-journal"}:
        raise ValueError("Store must be a dedicated directory")
    if DB_NAME + "-journal" in names and DB_NAME not in names:
        raise ValueError("Unexpected journal without database")
    for name in names:
        _check_private_file(fd, name)
    return names


class CaseStore:
    """One local connection per operation; serialized transactional updates."""

    def __init__(self, directory: str | Path, *, allow_create: bool = False):
        self._directory = Path(directory)
        self._allow_create = allow_create
        self._fd = None
        self._db = None

    def __enter__(self):
        if self._db is not None or self._fd is not None:
            raise RuntimeError("Store already open")
        self._fd = _open_private_directory(self._directory)
        try:
            names = _check_directory_entries(self._fd)
            created = DB_NAME not in names
            if created:
                if not self._allow_create:
                    raise ValueError("Case store does not exist")
                file_fd = os.open(
                    DB_NAME,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=self._fd,
                )
                try:
                    os.fchmod(file_fd, 0o600)
                finally:
                    os.close(file_fd)
            _check_private_file(self._fd, DB_NAME)
            # Fixed URI via open directory descriptor. SQLite may canonicalize
            # this path; the local directory and its parents must be trusted.
            uri = f"file:/proc/self/fd/{self._fd}/{DB_NAME}?mode=rw"
            self._db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5)
            _configure_native_defenses(self._db)
            self._db.execute("PRAGMA trusted_schema=OFF")
            if self._db.execute("PRAGMA trusted_schema").fetchone() != (0,):
                raise ValueError("SQLite trusted_schema setting unavailable")
            if hasattr(self._db, "setlimit"):
                self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SNAPSHOT_BYTES + 65536)
            self._db.execute("PRAGMA synchronous=FULL")
            if self._db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise ValueError("Unexpected SQLite journal mode")
            if created:
                with self._transaction():
                    self._db.execute(_SCHEMA)
                    self._db.execute(f"PRAGMA application_id={APPLICATION_ID}")
                    self._db.execute(f"PRAGMA user_version={STORE_VERSION}")
            if (
                self._db.execute("PRAGMA application_id").fetchone() != (APPLICATION_ID,)
                or self._db.execute("PRAGMA user_version").fetchone() != (STORE_VERSION,)
                or self._db.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
                != [("table", "cases", _SCHEMA)]
            ):
                raise ValueError("Unexpected case-store schema")
            # Bootstrap uses only fixed internal SQL. Once the exact schema
            # is established, enforce deny-by-default SQL for all operations.
            self._db.set_authorizer(_case_sql_authorizer)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            if self._db is not None:
                self._db.close()
        finally:
            self._db = None
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def _connection(self):
        if self._db is None:
            raise RuntimeError("Store is not open")
        return self._db

    @contextmanager
    def _transaction(self):
        db = self._connection()
        db.execute("BEGIN IMMEDIATE")
        try:
            yield
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def _load(self, case_id: str) -> CaseManifest:
        case_id = _uuid(case_id)
        row = self._connection().execute(
            "SELECT CASE WHEN length(CAST(snapshot AS BLOB)) <= ? "
            "THEN snapshot ELSE NULL END FROM cases WHERE case_id=?",
            (MAX_SNAPSHOT_BYTES, case_id),
        ).fetchone()
        if row is None:
            raise ValueError("Unknown case identifier")
        try:
            raw = row[0]
            if type(raw) is not str:
                raise ValueError("Invalid snapshot size or type")
            snapshot = json.loads(raw)
            case = CaseManifest.restore(snapshot)
            if case.case_id != case_id or _canonical_json(case.export()) != raw:
                raise ValueError("Invalid snapshot identity or encoding")
            return case
        except (ValueError, TypeError, RecursionError, OverflowError):
            raise ValueError("Invalid stored case manifest") from None

    @staticmethod
    def _encode(case: CaseManifest) -> str:
        # Validate before commit, including replay consistency.
        snapshot = case.export()
        CaseManifest.restore(snapshot)
        value = _canonical_json(snapshot)
        if len(value.encode("ascii")) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Case manifest exceeds storage limit")
        return value

    def create(self, case: CaseManifest) -> str:
        with self._transaction():
            db = self._connection()
            if db.execute("SELECT count(case_id) FROM cases").fetchone()[0] >= MAX_CASES:
                raise ValueError("Case count limit reached")
            db.execute("INSERT INTO cases VALUES (?, ?)", (case.case_id, self._encode(case)))
        return case.case_id

    def _save(self, case: CaseManifest) -> None:
        result = self._connection().execute(
            "UPDATE cases SET snapshot=? WHERE case_id=?",
            (self._encode(case), case.case_id),
        )
        if result.rowcount != 1:
            raise ValueError("Case update failed")

    def _observe(self, file_path: str | Path) -> dict:
        path = Path(file_path).absolute()
        if path.is_relative_to(self._directory.absolute()):
            raise ValueError("The case store cannot be an evidence source")
        # No user-supplied digest: read through original safe_io/integrity code.
        return register_evidence(path, max_bytes=MAX_EVIDENCE_BYTES)

    def add_file(self, case_id: str, file_path: str | Path, logical_name: str, actor: str) -> str:
        _label(logical_name, "logical name")
        _label(actor, "actor")
        with self._transaction():
            case = self._load(case_id)
            case._check_open()
            evidence_id = case.register_evidence(self._observe(file_path), logical_name, actor)
            self._save(case)
        return evidence_id

    def verify_file(self, case_id: str, evidence_id: str, file_path: str | Path, actor: str) -> str:
        _label(actor, "actor")
        with self._transaction():
            case = self._load(case_id)
            case._check_open()
            if _uuid(evidence_id) not in case._entries:
                raise ValueError("Unknown evidence identifier")
            try:
                observation = self._observe(file_path)
            except (ValueError, OSError, RuntimeError):
                observation = None
            result = case.verify_evidence(evidence_id, observation, actor)
            self._save(case)
        return result

    def review(self, case_id: str, actor: str) -> None:
        with self._transaction():
            case = self._load(case_id)
            case.review(actor)
            self._save(case)

    def close(self, case_id: str, actor: str) -> None:
        with self._transaction():
            case = self._load(case_id)
            case.close(actor)
            self._save(case)

    def list_ids(self) -> list[str]:
        rows = self._connection().execute(
            "SELECT case_id FROM cases ORDER BY case_id LIMIT ?", (MAX_CASES + 1,)
        ).fetchall()
        if len(rows) > MAX_CASES:
            raise ValueError("Case count exceeds store limit")
        return [_uuid(row[0]) for row in rows]

    def show(self, case_id: str) -> dict:
        return self._load(case_id).export()
