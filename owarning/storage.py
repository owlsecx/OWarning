

from __future__ import annotations
from .deps import Any, Dict, Optional, contextlib, json, os, sqlite3, threading
from .ui_primitives import err
from .utils import safe_mkdir

# ───────────────────────────────────────────────────────────────────
#   SQLITE STORAGE
# ───────────────────────────────────────────────────────────────────

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS events (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  time            TEXT    NOT NULL,
  hostname        TEXT,
  severity        TEXT    NOT NULL,
  score           INTEGER NOT NULL,
  confidence      TEXT    NOT NULL,
  file_path       TEXT,
  file_size       INTEGER,
  file_sha256     TEXT,
  file_mtime      REAL,
  file_ctime      REAL,
  process_json    TEXT,
  rule_hits_json  TEXT,
  procfs_json     TEXT,
  ptrace_json     TEXT,
  actions_json    TEXT,
  mode            TEXT,
  dry_run         INTEGER
);

CREATE TABLE IF NOT EXISTS ptrace_findings (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id    INTEGER REFERENCES events(id),
  time        TEXT    NOT NULL,
  tracer_pid  INTEGER,
  tracer_name TEXT,
  target_pid  INTEGER,
  target_name TEXT
);

CREATE INDEX IF NOT EXISTS idx_time     ON events(time);
CREATE INDEX IF NOT EXISTS idx_sev      ON events(severity);
CREATE INDEX IF NOT EXISTS idx_sha      ON events(file_sha256);
CREATE INDEX IF NOT EXISTS idx_score    ON events(score);
CREATE INDEX IF NOT EXISTS idx_hostname ON events(hostname);
"""

class SQLiteStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock   = threading.Lock()
        safe_mkdir(os.path.dirname(os.path.abspath(db_path)))
        os.close(os.open(self.db_path, os.O_RDWR | os.O_CREAT, 0o600))
        conn = sqlite3.connect(self.db_path)
        try:
            conn.executescript(SCHEMA_SQL)
        finally:
            conn.close()

    def insert_event(self, ev: Dict[str, Any]) -> Optional[int]:
        with self._lock:
            try:
                with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                    cur = conn.execute(
                        """
                        INSERT INTO events(
                            time, hostname, severity, score, confidence,
                            file_path, file_size, file_sha256, file_mtime, file_ctime,
                            process_json, rule_hits_json, procfs_json, ptrace_json,
                            actions_json, mode, dry_run
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            ev.get("time"),
                            ev.get("host", {}).get("hostname"),
                            ev.get("severity"),
                            int(ev.get("score", 0)),
                            ev.get("confidence", "LOW"),
                            ev.get("file", {}).get("path")   if ev.get("file") else None,
                            ev.get("file", {}).get("size")   if ev.get("file") else None,
                            ev.get("file", {}).get("sha256") if ev.get("file") else None,
                            ev.get("file", {}).get("mtime")  if ev.get("file") else None,
                            ev.get("file", {}).get("ctime")  if ev.get("file") else None,
                            json.dumps(ev.get("process"),    ensure_ascii=False),
                            json.dumps(ev.get("detections"), ensure_ascii=False),
                            json.dumps(ev.get("procfs"),     ensure_ascii=False),
                            json.dumps(ev.get("ptrace"),     ensure_ascii=False),
                            json.dumps(ev.get("action"),     ensure_ascii=False),
                            ev.get("mode"),
                            1 if ev.get("dry_run") else 0,
                        ),
                    )
                    event_id = cur.lastrowid
                    # Store ptrace findings in dedicated table
                    for pt in (ev.get("ptrace") or []):
                        conn.execute(
                            """
                            INSERT INTO ptrace_findings(event_id, time,
                                tracer_pid, tracer_name, target_pid, target_name)
                            VALUES(?,?,?,?,?,?)
                            """,
                            (
                                event_id,
                                ev.get("time"),
                                pt.get("tracer_pid"),
                                pt.get("tracer_name"),
                                pt.get("target_pid"),
                                pt.get("target_name"),
                            ),
                        )
                    conn.commit()
                    return event_id
            except sqlite3.Error as exc:
                err(f"SQLite error: {exc}")
                return None
