"""SQLite persistence layer.

All application data (scan history, notifications, quarantine, settings,
threat feeds) lives in a single local SQLite database. Access is serialised
with a lock so the database can be shared between the UI thread, the
download watcher and the local API server.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS url_checks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    url        TEXT NOT NULL,
    host       TEXT,
    verdict    TEXT NOT NULL,
    score      INTEGER NOT NULL DEFAULT 0,
    findings   TEXT NOT NULL DEFAULT '[]',
    sources    TEXT NOT NULL DEFAULT '[]',
    origin     TEXT NOT NULL DEFAULT 'manual',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS file_scans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    path       TEXT NOT NULL,
    name       TEXT NOT NULL,
    size       INTEGER,
    sha256     TEXT,
    file_type  TEXT,
    verdict    TEXT NOT NULL,
    score      INTEGER NOT NULL DEFAULT 0,
    findings   TEXT NOT NULL DEFAULT '[]',
    sources    TEXT NOT NULL DEFAULT '[]',
    origin     TEXT NOT NULL DEFAULT 'manual',
    action     TEXT NOT NULL DEFAULT 'none',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS phishing_checks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    subject    TEXT,
    sender     TEXT,
    verdict    TEXT NOT NULL,
    score      INTEGER NOT NULL DEFAULT 0,
    findings   TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS leak_checks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,
    target       TEXT NOT NULL,
    breach_count INTEGER NOT NULL DEFAULT 0,
    details      TEXT NOT NULL DEFAULT '[]',
    created_at   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS watched_targets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,
    value        TEXT NOT NULL,
    known        TEXT NOT NULL DEFAULT '[]',
    last_checked REAL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    level      TEXT NOT NULL,
    title      TEXT NOT NULL,
    message    TEXT NOT NULL,
    category   TEXT NOT NULL DEFAULT 'general',
    ref_table  TEXT,
    ref_id     INTEGER,
    is_read    INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER,
    name          TEXT NOT NULL,
    original_path TEXT NOT NULL,
    stored_path   TEXT NOT NULL,
    sha256        TEXT,
    reason        TEXT,
    status        TEXT NOT NULL DEFAULT 'quarantined',
    created_at    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_entries (
    url      TEXT PRIMARY KEY,
    host     TEXT NOT NULL,
    source   TEXT NOT NULL,
    added_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feed_host ON feed_entries(host);
CREATE INDEX IF NOT EXISTS idx_url_created ON url_checks(created_at);
CREATE INDEX IF NOT EXISTS idx_file_created ON file_scans(created_at);
CREATE INDEX IF NOT EXISTS idx_notif_created ON notifications(created_at);
"""

THREAT_VERDICTS = ("dangerous", "suspicious")


def _now() -> float:
    return time.time()


class Database:
    """Thread-safe wrapper around a SQLite connection."""

    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ------------------------------------------------------------------ core
    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur.lastrowid or cur.rowcount

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self._lock:
            self._conn.executemany(sql, rows)
            self._conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        with self._lock:
            row = self._conn.execute(sql, tuple(params)).fetchone()
            return row[0] if row else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -------------------------------------------------------------- settings
    def get_setting(self, key: str, default: Any = None) -> Any:
        raw = self.scalar("SELECT value FROM settings WHERE key=?", (key,))
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return default

    def set_setting(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    # ------------------------------------------------------------ url checks
    def add_url_check(self, url: str, host: str, verdict: str, score: int,
                      findings: list, sources: list, origin: str) -> int:
        return self.execute(
            "INSERT INTO url_checks(url, host, verdict, score, findings, sources, origin, created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (url, host, verdict, score, json.dumps(findings), json.dumps(sources), origin, _now()),
        )

    def url_history(self, limit: int = 100) -> list[dict]:
        return self._decode(self.query(
            "SELECT * FROM url_checks ORDER BY created_at DESC, id DESC LIMIT ?", (limit,)))

    # ------------------------------------------------------------ file scans
    def add_file_scan(self, path: str, name: str, size: int | None, sha256: str | None,
                      file_type: str, verdict: str, score: int, findings: list,
                      sources: list, origin: str) -> int:
        return self.execute(
            "INSERT INTO file_scans(path, name, size, sha256, file_type, verdict, score, findings,"
            " sources, origin, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (path, name, size, sha256, file_type, verdict, score, json.dumps(findings),
             json.dumps(sources), origin, _now()),
        )

    def set_file_action(self, scan_id: int, action: str) -> None:
        self.execute("UPDATE file_scans SET action=? WHERE id=?", (action, scan_id))

    def file_history(self, limit: int = 100, origin: str | None = None) -> list[dict]:
        if origin:
            rows = self.query(
                "SELECT * FROM file_scans WHERE origin=? ORDER BY created_at DESC, id DESC LIMIT ?",
                (origin, limit))
        else:
            rows = self.query(
                "SELECT * FROM file_scans ORDER BY created_at DESC, id DESC LIMIT ?", (limit,))
        return self._decode(rows)

    def get_file_scan(self, scan_id: int) -> dict | None:
        rows = self._decode(self.query("SELECT * FROM file_scans WHERE id=?", (scan_id,)))
        return rows[0] if rows else None

    # -------------------------------------------------------- phishing checks
    def add_phishing_check(self, subject: str, sender: str, verdict: str, score: int,
                           findings: list) -> int:
        return self.execute(
            "INSERT INTO phishing_checks(subject, sender, verdict, score, findings, created_at)"
            " VALUES(?,?,?,?,?,?)",
            (subject, sender, verdict, score, json.dumps(findings), _now()),
        )

    def phishing_history(self, limit: int = 50) -> list[dict]:
        return self._decode(self.query(
            "SELECT * FROM phishing_checks ORDER BY created_at DESC, id DESC LIMIT ?", (limit,)))

    # ------------------------------------------------------------ leak checks
    def add_leak_check(self, kind: str, target: str, breaches: list) -> int:
        return self.execute(
            "INSERT INTO leak_checks(kind, target, breach_count, details, created_at)"
            " VALUES(?,?,?,?,?)",
            (kind, target, len(breaches), json.dumps(breaches), _now()),
        )

    def leak_history(self, limit: int = 50) -> list[dict]:
        rows = self.query(
            "SELECT * FROM leak_checks ORDER BY created_at DESC, id DESC LIMIT ?", (limit,))
        for r in rows:
            r["details"] = json.loads(r.get("details") or "[]")
        return rows

    def watched_targets(self, kind: str | None = None) -> list[dict]:
        if kind:
            rows = self.query("SELECT * FROM watched_targets WHERE kind=? ORDER BY value", (kind,))
        else:
            rows = self.query("SELECT * FROM watched_targets ORDER BY kind, value")
        for r in rows:
            r["known"] = json.loads(r.get("known") or "[]")
        return rows

    def add_watched_target(self, kind: str, value: str) -> None:
        self.execute("INSERT OR IGNORE INTO watched_targets(kind, value) VALUES(?, ?)",
                     (kind, value))

    def remove_watched_target(self, target_id: int) -> None:
        self.execute("DELETE FROM watched_targets WHERE id=?", (target_id,))

    def update_watched_target(self, target_id: int, known: list[str]) -> None:
        self.execute("UPDATE watched_targets SET known=?, last_checked=? WHERE id=?",
                     (json.dumps(sorted(set(known))), _now(), target_id))

    # ---------------------------------------------------------- notifications
    def add_notification(self, level: str, title: str, message: str, category: str,
                         ref_table: str | None = None, ref_id: int | None = None) -> int:
        return self.execute(
            "INSERT INTO notifications(level, title, message, category, ref_table, ref_id,"
            " created_at) VALUES(?,?,?,?,?,?,?)",
            (level, title, message, category, ref_table, ref_id, _now()),
        )

    def notifications(self, limit: int = 100, level: str | None = None) -> list[dict]:
        if level:
            return self.query(
                "SELECT * FROM notifications WHERE level=? ORDER BY created_at DESC, id DESC LIMIT ?",
                (level, limit))
        return self.query(
            "SELECT * FROM notifications ORDER BY created_at DESC, id DESC LIMIT ?", (limit,))

    def unread_count(self) -> int:
        return int(self.scalar("SELECT COUNT(*) FROM notifications WHERE is_read=0") or 0)

    def mark_all_read(self) -> None:
        self.execute("UPDATE notifications SET is_read=1 WHERE is_read=0")

    def clear_notifications(self) -> None:
        self.execute("DELETE FROM notifications")

    # ------------------------------------------------------------- quarantine
    def add_quarantine(self, scan_id: int | None, name: str, original_path: str,
                       stored_path: str, sha256: str | None, reason: str) -> int:
        return self.execute(
            "INSERT INTO quarantine(scan_id, name, original_path, stored_path, sha256, reason,"
            " created_at) VALUES(?,?,?,?,?,?,?)",
            (scan_id, name, original_path, stored_path, sha256, reason, _now()),
        )

    def quarantine_items(self, status: str | None = "quarantined") -> list[dict]:
        if status:
            return self.query(
                "SELECT * FROM quarantine WHERE status=? ORDER BY created_at DESC", (status,))
        return self.query("SELECT * FROM quarantine ORDER BY created_at DESC")

    def get_quarantine(self, item_id: int) -> dict | None:
        rows = self.query("SELECT * FROM quarantine WHERE id=?", (item_id,))
        return rows[0] if rows else None

    def set_quarantine_status(self, item_id: int, status: str) -> None:
        self.execute("UPDATE quarantine SET status=? WHERE id=?", (status, item_id))

    # ------------------------------------------------------------ threat feed
    def replace_feed(self, source: str, entries: list[tuple[str, str]]) -> None:
        now = _now()
        with self._lock:
            self._conn.execute("DELETE FROM feed_entries WHERE source=?", (source,))
            self._conn.executemany(
                "INSERT OR IGNORE INTO feed_entries(url, host, source, added_at) VALUES(?,?,?,?)",
                [(u, h, source, now) for u, h in entries],
            )
            self._conn.commit()

    def feed_entries(self) -> list[tuple[str, str]]:
        with self._lock:
            return [(r[0], r[1]) for r in
                    self._conn.execute("SELECT url, host FROM feed_entries").fetchall()]

    def feed_count(self) -> int:
        return int(self.scalar("SELECT COUNT(*) FROM feed_entries") or 0)

    # ------------------------------------------------------------- statistics
    def stats(self) -> dict:
        files_threats = self.scalar(
            "SELECT COUNT(*) FROM file_scans WHERE verdict IN ('dangerous','suspicious')") or 0
        url_threats = self.scalar(
            "SELECT COUNT(*) FROM url_checks WHERE verdict IN ('dangerous','suspicious')") or 0
        phishing_threats = self.scalar(
            "SELECT COUNT(*) FROM phishing_checks WHERE verdict IN ('dangerous','suspicious')") or 0
        return {
            "threats": int(files_threats + url_threats + phishing_threats),
            "files_scanned": int(self.scalar("SELECT COUNT(*) FROM file_scans") or 0),
            "suspicious_sites": int(self.scalar(
                "SELECT COUNT(DISTINCT host) FROM url_checks"
                " WHERE verdict IN ('dangerous','suspicious')") or 0),
            "urls_checked": int(self.scalar("SELECT COUNT(*) FROM url_checks") or 0),
            "messages_checked": int(self.scalar("SELECT COUNT(*) FROM phishing_checks") or 0),
            "quarantined": int(self.scalar(
                "SELECT COUNT(*) FROM quarantine WHERE status='quarantined'") or 0),
            "unresolved_dangers": int(self.scalar(
                "SELECT COUNT(*) FROM file_scans WHERE verdict='dangerous' AND action='none'"
                " AND created_at > ?", (_now() - 7 * 86400,)) or 0),
        }

    def daily_activity(self, days: int = 7) -> list[dict]:
        """Per-day counts of analyses and threats for the activity chart."""
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        out = []
        for i in range(days - 1, -1, -1):
            start = today - timedelta(days=i)
            end = start + timedelta(days=1)
            s, e = start.timestamp(), end.timestamp()
            analysed = 0
            threats = 0
            for table in ("url_checks", "file_scans", "phishing_checks"):
                analysed += self.scalar(
                    f"SELECT COUNT(*) FROM {table} WHERE created_at>=? AND created_at<?",
                    (s, e)) or 0
                threats += self.scalar(
                    f"SELECT COUNT(*) FROM {table} WHERE created_at>=? AND created_at<?"
                    " AND verdict IN ('dangerous','suspicious')", (s, e)) or 0
            out.append({"day": start, "analysed": int(analysed), "threats": int(threats)})
        return out

    def clear_history(self) -> None:
        with self._lock:
            for table in ("url_checks", "file_scans", "phishing_checks", "leak_checks",
                          "notifications"):
                self._conn.execute(f"DELETE FROM {table}")
            self._conn.commit()

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _decode(rows: list[dict]) -> list[dict]:
        for r in rows:
            for key in ("findings", "sources"):
                if key in r and isinstance(r[key], str):
                    try:
                        r[key] = json.loads(r[key])
                    except ValueError:
                        r[key] = []
        return rows
