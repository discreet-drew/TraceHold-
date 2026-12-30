import hashlib
import json
import sqlite3
from dataclasses import asdict, replace

from audit_trail.schema import AuditEvent

GENESIS = "0" * 64


def compute_hash(fields: dict) -> str:
    body = {k: v for k, v in fields.items() if k != "record_hash"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def append(conn: sqlite3.Connection, event: AuditEvent) -> AuditEvent:
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR IGNORE INTO sessions VALUES (?, ?)",
            (event.session_id, event.timestamp),
        )
        last = conn.execute(
            "SELECT seq, record_hash FROM session_events"
            " WHERE session_id = ? ORDER BY seq DESC LIMIT 1",
            (event.session_id,),
        ).fetchone()
        seq, prev_hash = (last[0] + 1, last[1]) if last else (1, GENESIS)
        event = replace(event, seq=seq, prev_hash=prev_hash)
        event = replace(event, record_hash=compute_hash(asdict(event)))
        row = asdict(event)
        columns = ", ".join(row)
        marks = ", ".join("?" * len(row))
        conn.execute(
            f"INSERT INTO session_events ({columns}) VALUES ({marks})",
            tuple(row.values()),
        )
    return event