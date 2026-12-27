import sqlite3
import pytest
from audit_trail.db import init_db


def test_init_is_repeatable_and_log_is_append_only(tmp_path):
    path = tmp_path / "audit.db"
    init_db(path).close()
    conn = init_db(path)
    conn.execute("INSERT INTO sessions VALUES ('s1', 't')")
    conn.execute(
        "INSERT INTO session_events (session_id, seq, action_id, phase, action_type,"
        " target, timestamp, decision, prev_hash, record_hash)"
        " VALUES ('s1', 1, 'a1', 'started', 'shell', 'ls', 't', 'allowed', '', 'h')"
    )
   
    for sql in ("UPDATE session_events SET target='x'", "DELETE FROM session_events"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(sql)
    conn.close()

    