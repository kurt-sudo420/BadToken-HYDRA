"""Framework-independent, conservative outbound-attempt reservations.

A reservation is committed BEFORE transport. A crash between reservation and
delivery can overcount by one; it can never refund an uncertain request. SQLite
serializes writers across processes. This is accounting, not a network sandbox.
"""
import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class RequestJournal:
    @staticmethod
    def read_counts(path):
        """Read an existing journal without creating a database or changing its identity.

        Read-only first. A writer killed mid-transaction leaves a hot rollback journal that only a read-write
        connection may roll back, and a Windows UNC path (file://server/share/...) is not a URI SQLite accepts:
        both fall back to a read-write open of the existing file, which still never creates a database.
        """
        path = Path(path)
        try:
            return RequestJournal._counts(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True))
        except sqlite3.OperationalError:
            if not path.is_file():
                raise
        # Only an existing file is opened, so a missing journal is never created here.
        return RequestJournal._counts(sqlite3.connect(str(path), timeout=30))

    @staticmethod
    def _counts(db):
        try:
            return dict(db.execute("SELECT role,n FROM counts"))
        finally:
            db.close()

    def __init__(self, path, limit, role_limits, identity=None, allow_limit_change=False):
        """Open or create the journal at path.

        The journal is bound to identity (what the requests go to) and to the limits. allow_limit_change lets a
        resumed execution enforce new limits on the counts already recorded, as long as the identity is the
        same; a journal written before the identity was stored on its own can only be reopened unchanged.
        """
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.limit, self.role_limits = limit, dict(role_limits)
        config = {"schema": 1, "limit": limit, "roles": role_limits, "identity": identity}
        fingerprint = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
        target = hashlib.sha256(json.dumps({"schema": 1, "identity": identity}, sort_keys=True).encode()).hexdigest()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS counts (role TEXT PRIMARY KEY, n INTEGER NOT NULL CHECK(n>=0))")
            db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), blocked INTEGER NOT NULL, cancelled INTEGER NOT NULL)")
            stored = db.execute("SELECT fingerprint FROM config WHERE id=1").fetchone()
            known = db.execute("SELECT fingerprint FROM identity WHERE id=1").fetchone()
            if stored is not None and stored[0] != fingerprint:
                if not (allow_limit_change and known is not None and known[0] == target):
                    raise ValueError("Request journal identity or limits changed; use a new execution directory")
                # Same target, new limits: the counts already reserved stay and the new limits apply to them.
                db.execute("UPDATE config SET fingerprint=? WHERE id=1", (fingerprint,))
            db.execute("INSERT OR IGNORE INTO config VALUES (1, ?)", (fingerprint,))
            # Stored only once the whole fingerprint matched, so a legacy journal never gains an identity it lacked.
            db.execute("INSERT OR IGNORE INTO identity VALUES (1, ?)", (target,))
            db.execute("INSERT OR IGNORE INTO state VALUES (1, 0, 0)")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        try:
            with db:
                yield db
        finally:
            db.close()

    def restore_floor(self, counts):
        """Import older evidence counts without refunding journal reservations."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for role, n in counts.items():
                if type(n) is not int or n < 0:
                    raise ValueError("Invalid prior request count")
                db.execute("INSERT INTO counts VALUES (?, ?) ON CONFLICT(role) DO UPDATE SET n=MAX(n, excluded.n)", (role, n))

    def reserve(self, role):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            counts = dict(db.execute("SELECT role,n FROM counts"))
            blocked, cancelled = db.execute("SELECT blocked,cancelled FROM state WHERE id=1").fetchone()
            role_limit = self.role_limits.get(role)
            reason = ("execution cancelled" if cancelled else
                      "total request budget exhausted" if self.limit is not None and sum(counts.values()) >= self.limit else
                      f"{role} request budget exhausted" if role_limit is not None and counts.get(role, 0) >= role_limit else None)
            if reason:
                db.execute("UPDATE state SET blocked=blocked+1 WHERE id=1")
            else:
                db.execute("INSERT INTO counts VALUES (?,1) ON CONFLICT(role) DO UPDATE SET n=n+1", (role,))
            return reason

    def cancel(self):
        with self.connect() as db:
            db.execute("UPDATE state SET cancelled=1 WHERE id=1")

    def snapshot(self):
        with self.connect() as db:
            db.execute("BEGIN")
            counts = dict(db.execute("SELECT role,n FROM counts"))
            blocked, cancelled = db.execute("SELECT blocked,cancelled FROM state WHERE id=1").fetchone()
            return counts, blocked, bool(cancelled)
