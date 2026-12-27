import sqlite3
from pathlib import Path

SCHEMA_V1 = """
BEGIN;
CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL
);
CREATE TABLE session_events (
    session_id  TEXT NOT NULL REFERENCES sessions(session_id),
    seq         INTEGER NOT NULL,
    action_id   TEXT NOT NULL,
    phase       TEXT NOT NULL CHECK (phase IN ('started','finished','denied')),
    action_type TEXT NOT NULL CHECK (action_type IN ('file_write','shell','http')),
    target      TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    decision    TEXT NOT NULL CHECK (decision IN ('allowed','denied','prompted')),
    rationale   TEXT,
    diff        TEXT,
    exit_code   INTEGER,
    stdout      TEXT,
    stderr      TEXT,
    prev_hash   TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    PRIMARY KEY (session_id, seq)
);
CREATE TRIGGER events_no_update BEFORE UPDATE ON session_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON session_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
PRAGMA user_version = 1;
COMMIT;
"""


def init_db(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
        conn.executescript(SCHEMA_V1)
    return conn