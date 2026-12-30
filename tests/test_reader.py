import sqlite3

import pytest

from audit_trail.reader import list_sessions, load_events, open_readonly, verify
from audit_trail.session import audit_session


def test_verify_detects_tampering():
    with audit_session() as session:
        for name in ("a", "b", "c"):
            session.record(
                action_id=name, phase="started", action_type="shell",
                target=name, decision="allowed",
            )

    conn = open_readonly("audit.db")
    assert list_sessions(conn)[0]["events"] == 3
    events = load_events(conn, session.session_id)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM sessions")
    conn.close()

    head = events[-1]["record_hash"]
    assert verify(events, head) is None
    assert verify([events[0], events[2]]) == "event 2 is missing"
    assert verify(events[:2]) is None  
    assert verify(events[:2], head) is not None
    events[1]["target"] = "edited"
    assert verify(events) == "event 2 was altered"

