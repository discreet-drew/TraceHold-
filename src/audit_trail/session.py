import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime

from audit_trail.permissions import Policy
from audit_trail.schema import AuditEvent
from audit_trail.capture import truncate
from audit_trail.redact import redact


@dataclass
class Session:
    policy: Policy
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    events: list[AuditEvent] = field(default_factory=list)

    def record(self, **fields) -> AuditEvent:
        event = AuditEvent(
            session_id=self.session_id,
            seq=len(self.events) + 1,
            timestamp=datetime.now(UTC).isoformat(),
            prev_hash="",  
            record_hash="",
            **fields,
        )
        self.events.append(event)
        return event


_current: ContextVar[Session | None] = ContextVar("audit_session", default=None)


def current_session() -> Session:
    session = _current.get()
    if session is None:
        raise RuntimeError("no active audit_session()")
    return session


@contextmanager
def audit_session(policy: Policy = Policy()) -> Iterator[Session]:
    session = Session(policy)
    token = _current.set(session)
    try:
        yield session
    finally:
        _current.reset(token)
        