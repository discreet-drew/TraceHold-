import sqlite3
from dataclasses import asdict

from audit_trail.db import init_db
from audit_trail.schema import AuditEvent
from audit_trail.writer import GENESIS, append, compute_hash

def chained_connected_events(tmp_path):
    path=tmp_path/"audit.db"
    draft = AuditEvent(
         session_id="s1", action_id="a1", seq=0, phase="started", action_type="shell",
        target="ls", timestamp="t", decision="allowed", prev_hash="", record_hash="",
    )
    one,two=init_db(path), init_db(path)
    first=append(one, draft)
    second=append(two, draft)

    assert (first.seq, second.seq)==(1,2)
    assert first.prev_hash==GENESIS
    assert second.prev_hash == first.record_hash

    two.row_factory = sqlite3.Row
    for row in two.execute("SELECT * FROM session_event"):
        assert compute_hash(dict(row))==row["record_hash"]
    assert asdict(second)["record_hash"] != first.record_hash
    one.close()
    two.close()

    