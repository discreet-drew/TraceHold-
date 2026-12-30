import sqlite3
from pathlib import Path

from audit_trail.writer import GENESIS, compute_hash


def open_readonly(path: str | Path) -> sqlite3.Connection:
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def list_sessions(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT s.session_id, s.started_at, COUNT(e.seq) AS events"
        " FROM sessions s LEFT JOIN session_events e USING (session_id)"
        " GROUP BY s.session_id ORDER BY s.started_at DESC"
    )
    return [dict(row) for row in rows]


def load_events(conn: sqlite3.Connection, session_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM session_events WHERE session_id = ? ORDER BY seq",
        (session_id,),
    )
    return [dict(row) for row in rows]


def verify(events: list[dict], expected_head: str | None = None) -> str | None:
    """Return None if the chain is intact, otherwise a description of the problem."""
    prev_hash = GENESIS
    for number, event in enumerate(events, start=1):
        if event["seq"] != number:
            return f"event {number} is missing"
        if event["prev_hash"] != prev_hash:
            return f"broken link at event {number}"
        if event["record_hash"] != compute_hash(event):
            return f"event {number} was altered"
        prev_hash = event["record_hash"]
    if expected_head is not None and prev_hash != expected_head:
        return "latest hash does not match the saved copy"
    return None