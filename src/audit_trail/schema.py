from dataclasses import dataclass 
from enum import StrEnum 

class ActionType(StrEnum):
    FILE_WRITE = "file_write"
    SHELL = "shell"
    HTTP = "http"

class Phase(StrEnum):
    STARTED = "started"
    FINISHED = "finished"
    DENIED = "denied"

class Decision(StrEnum):
    ALLOWED = "allowed"
    DENIED= "denied"
    PROMPTED = "prompted"

@dataclass (frozen=True, kw_only=True)
class AuditEvent:
    session_id: str
    action_id: str
    seq: int
    phase: Phase
    action_type: ActionType
    target: str
    timestamp: str
    decision: Decision
    rationale: str | None = None
    diff: str | None = None
    exit_code: int | None = None
    stdout: str | None = None
    stderr: str | None = None
    prev_hash=str
    record_hash=str
