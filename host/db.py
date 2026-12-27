"""SQLite storage: analyses, events and detections."""

import json
import sqlite3
import threading
from datetime import datetime, timezone

import rules

TOOL_VERSION = "1.6.0"  # Fennec's own version; raise it with every release

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY,
    file_name TEXT, sha256 TEXT, size INTEGER,
    status TEXT NOT NULL, verdict TEXT, timeout_s INTEGER,
    created_at TEXT NOT NULL, started_at TEXT, ended_at TEXT, error TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id),
    ts TEXT, received_at TEXT NOT NULL, kind TEXT NOT NULL,
    pid INTEGER, ppid INTEGER, image TEXT, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_by_analysis ON events(analysis_id, id);
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id),
    rule_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
    mitre TEXT, event_ids TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_detection_per_rule ON detections(analysis_id, rule_id);
CREATE TABLE IF NOT EXISTS steps (
    id INTEGER PRIMARY KEY,
    analysis_id INTEGER NOT NULL REFERENCES analyses(id),
    ts TEXT NOT NULL, step TEXT NOT NULL, detail TEXT NOT NULL
);
"""
# Columns added after the first version; added to an older database when it is opened.
NEW_COLUMNS = {"test_folder": "TEXT", "sample_file": "TEXT", "end_reason": "TEXT", "end_detail": "TEXT",
               "as_admin": "INTEGER NOT NULL DEFAULT 0", "fake_net": "INTEGER NOT NULL DEFAULT 1",
               "vm": "TEXT", "versions": "TEXT"}

LIVE_MONITOR = "Live monitor"  # file_name of a session with no sample


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Database:
    def __init__(self, path):
        self.path = str(path)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)
            have = {row[1] for row in self._conn.execute("PRAGMA table_info(analyses)")}
            for name, kind in NEW_COLUMNS.items():
                if name not in have:
                    self._conn.execute(f"ALTER TABLE analyses ADD COLUMN {name} {kind}")
            # Scans from before a time limit ruled out "clean".
            self._conn.execute("UPDATE analyses SET verdict='inconclusive' "
                               "WHERE verdict='clean' AND end_reason='timeout'")

    def _query(self, sql, args=()):
        with self._lock:
            return [dict(row) for row in self._conn.execute(sql, args)]

    def end_monitoring(self):
        """Mark every open monitoring session as ended. Returns the ids it ended."""
        with self._lock, self._conn:
            ids = [r[0] for r in self._conn.execute("SELECT id FROM analyses WHERE status='monitoring'")]
            self._conn.execute(
                "UPDATE analyses SET status='ended', ended_at=? WHERE status='monitoring'", (now(),))
        return ids

    def has_running_scan(self):
        return bool(self._query("SELECT 1 FROM analyses WHERE status='running' LIMIT 1", ()))

    def start_monitoring(self):
        """Open a new monitoring session (an analysis with no sample) and return it."""
        with self._lock, self._conn:
            stamp = now()
            cursor = self._conn.execute(
                "INSERT INTO analyses (file_name, status, created_at, started_at) "
                "VALUES (?, 'monitoring', ?, ?)", (LIVE_MONITOR, stamp, stamp))
        return self.get_analysis(cursor.lastrowid)

    def get_analysis(self, analysis_id):
        rows = self._query("SELECT * FROM analyses WHERE id=?", (analysis_id,))
        return rows[0] if rows else None

    def list_analyses(self, limit=50):
        return self._query(
            "SELECT a.*, (SELECT COUNT(*) FROM events e WHERE e.analysis_id=a.id) AS event_count "
            "FROM analyses a ORDER BY a.id DESC LIMIT ?", (limit,))

    def list_scans(self, limit=1000):
        """Analyses of a sample (no live monitoring), newest first, with their serious rules."""
        rows = self._query(
            "SELECT id, file_name, sha256, size, status, verdict, timeout_s, created_at, ended_at, "
            "end_reason, end_detail, error FROM analyses WHERE sha256 IS NOT NULL ORDER BY id DESC LIMIT ?",
            (limit,))
        found = {}
        for d in self._query("SELECT analysis_id, rule_id, title, severity FROM detections WHERE severity != 'info' ORDER BY id"):
            found.setdefault(d["analysis_id"], []).append(
                {"rule": d["rule_id"], "title": d["title"], "severity": d["severity"]})
        for row in rows:
            row["findings"] = found.get(row["id"], [])
            row["elapsed_s"] = json.loads(row.pop("end_detail") or "{}").get("elapsed_s")
        return rows

    def add_events(self, analysis_id, events):
        """Store a batch of events and return them as stored, with ids."""
        received = now()
        rows = [(analysis_id, e["ts"], received, e["kind"], e["pid"], e["ppid"], e["image"],
                 json.dumps(e["data"])) for e in events]
        with self._lock, self._conn:
            first = None
            for row in rows:
                cursor = self._conn.execute(
                    "INSERT INTO events (analysis_id, ts, received_at, kind, pid, ppid, image, data) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", row)
                first = first or cursor.lastrowid
        return [
            {"id": first + i, "analysis_id": analysis_id, "received_at": received, **e}
            for i, e in enumerate(events)
        ]

    def get_events(self, analysis_id, after_id=0):
        rows = self._query(
            "SELECT * FROM events WHERE analysis_id=? AND id>? ORDER BY id", (analysis_id, after_id))
        for row in rows:
            row["data"] = json.loads(row["data"])
        return rows

    def save_detection(self, analysis_id, rule_id, severity, title, mitre, event_ids):
        """Add a detection, or replace the evidence of the same rule in the same analysis."""
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO detections (analysis_id, rule_id, severity, title, mitre, event_ids) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(analysis_id, rule_id) DO UPDATE SET "
                "severity=excluded.severity, title=excluded.title, mitre=excluded.mitre, "
                "event_ids=excluded.event_ids",
                (analysis_id, rule_id, severity, title, mitre, json.dumps(event_ids)))

    def delete_detection(self, analysis_id, rule_id):
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM detections WHERE analysis_id=? AND rule_id=?", (analysis_id, rule_id))

    def get_detections(self, analysis_id):
        rows = self._query("SELECT * FROM detections WHERE analysis_id=? ORDER BY id", (analysis_id,))
        for row in rows:
            row["event_ids"] = json.loads(row["event_ids"])
        return rows

    def set_verdict(self, analysis_id, verdict):
        with self._lock, self._conn:
            self._conn.execute("UPDATE analyses SET verdict=? WHERE id=?", (verdict, analysis_id))

    # Analyses of a sample: (queued →) preparing (VM being reset) → waiting (VM starting) → running (agent has the task) → ended / failed.

    def create_analysis(self, file_name, sha256, size, timeout_s, test_folder, sample_file,
                        status="waiting", as_admin=False, fake_net=True, vm=None):
        with self._lock, self._conn:
            cursor = self._conn.execute(
                "INSERT INTO analyses (file_name, sha256, size, status, timeout_s, created_at, "
                "test_folder, sample_file, as_admin, fake_net, vm) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (file_name, sha256, size, status, timeout_s, now(), test_folder, sample_file, int(bool(as_admin)),
                 int(bool(fake_net)), vm))
        return self.get_analysis(cursor.lastrowid)

    def fail_unfinished(self, error):
        """Mark analyses left waiting or running by an earlier, interrupted run as failed.

        Returns them as they were. Queued ones stay queued.
        """
        unfinished = "status IN ('preparing', 'waiting', 'running')"
        with self._lock, self._conn:
            rows = [dict(row) for row in self._conn.execute(f"SELECT * FROM analyses WHERE {unfinished}")]
            self._conn.execute(
                "UPDATE analyses SET status='failed', end_reason='host_error', error=?, ended_at=?, "
                "verdict=CASE WHEN verdict IN ('malicious', 'suspicious') THEN verdict ELSE 'inconclusive' END "
                f"WHERE {unfinished}", (error, now()))
        return rows

    def set_status(self, analysis_id, status):
        with self._lock, self._conn:
            self._conn.execute("UPDATE analyses SET status=? WHERE id=?", (status, analysis_id))

    def set_waiting(self, analysis_id):
        """The VM is clean: the next agent that says hello gets this analysis."""
        self.set_status(analysis_id, "waiting")

    def queued(self):
        """Analyses waiting for their turn, oldest first."""
        return self._query("SELECT * FROM analyses WHERE status='queued' ORDER BY id")

    def _stamp_versions(self, analysis_id):
        """Keep the versions of this program that made the run. Written once, when the run happens."""
        self._conn.execute("UPDATE analyses SET versions=? WHERE id=? AND versions IS NULL",
                           (json.dumps({"tool": TOOL_VERSION, "rules": rules.RULES_VERSION}), analysis_id))

    def claim_waiting(self):
        """Hand the oldest waiting analysis to the agent that just said hello, or return None."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT id FROM analyses WHERE status='waiting' ORDER BY id LIMIT 1").fetchone()
            if not row:
                return None
            self._conn.execute("UPDATE analyses SET status='running', started_at=? WHERE id=?",
                               (now(), row[0]))
            self._stamp_versions(row[0])
        return self.get_analysis(row[0])

    def finish(self, analysis_id, status, end_reason=None, end_detail=None, error=None):
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE analyses SET status=?, ended_at=?, end_reason=?, end_detail=?, error=? WHERE id=?",
                (status, now(), end_reason, json.dumps(end_detail) if end_detail is not None else None,
                 error, analysis_id))
            self._stamp_versions(analysis_id)  # for a run that ended before the agent connected

    def log_step(self, analysis_id, step, **detail):
        """Record one step of an analysis (VM reset, start, end...) with the time it happened."""
        with self._lock, self._conn:
            self._conn.execute("INSERT INTO steps (analysis_id, ts, step, detail) VALUES (?, ?, ?, ?)",
                               (analysis_id, now(), step, json.dumps(detail)))

    def get_steps(self, analysis_id):
        rows = self._query("SELECT ts, step, detail FROM steps WHERE analysis_id=? ORDER BY id", (analysis_id,))
        for row in rows:
            row["detail"] = json.loads(row["detail"])
        return rows

    def previous_analysis(self, analysis_id):
        """The analysis of a sample just before this one, or None."""
        rows = self._query("SELECT * FROM analyses WHERE id<? AND sha256 IS NOT NULL ORDER BY id DESC LIMIT 1",
                           (analysis_id,))
        return rows[0] if rows else None
