from audit_trail.db import init_db
from audit_trail.session import audit_session


def test_events_survive_the_session():
    with audit_session() as session:
        session.record(
            action_id="a1", phase="started", action_type="shell",
            target="ls", decision="allowed",
        )

    conn = init_db("audit.db")
    rows = conn.execute("SELECT seq, target FROM session_events").fetchall()
    conn.close()
    assert rows == [(1, "ls")]

    