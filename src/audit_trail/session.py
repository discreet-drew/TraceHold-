import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from audit_trail.capture import truncate
from audit_trail.db import init_db
from audit_trail.permissions import Policy
from audit_trail.redact import redact
from audit_trail.schema import AuditEvent
from audit_trail.writer import append


@dataclass
class Session:
    policy: Policy
    conn: sqlite3.Connection
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    events: list[AuditEvent] = field(default_factory=list)

    def record(self, **fields) -> AuditEvent:
        for name in ("target", "rationale", "diff", "stdout", "stderr"):
            if fields.get(name) is not None:
                fields[name] = truncate(redact(fields[name]))
        draft = AuditEvent(
            session_id=self.session_id,
            seq=0,  # the writer assigns seq and hashes
            timestamp=datetime.now(UTC).isoformat(),
            prev_hash="",
            record_hash="",
            **fields,
        )
        event = append(self.conn, draft)
        self.events.append(event)
        return event


_current: ContextVar[Session | None] = ContextVar("audit_session", default=None)


def current_session() -> Session:
    session = _current.get()
    if session is None:
        raise RuntimeError("no active audit_session()")
    return session


@contextmanager
def audit_session(
    policy: Policy = Policy(), db_path: str | Path = "audit.db"
) -> Iterator[Session]:
    conn = init_db(db_path)
    session = Session(policy, conn)
    token = _current.set(session)
    try:
        yield session
    finally:
        _current.reset(token)
        conn.close()