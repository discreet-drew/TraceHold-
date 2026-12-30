import subprocess
import uuid
from collections.abc import Callable
from functools import wraps

from audit_trail.capture import file_diff
from audit_trail.schema import ActionType, Decision, Phase
from audit_trail.session import current_session


class ActionDenied(Exception):
    pass


def _as_text(output: str | bytes | None) -> str | None:
    return output.decode(errors="replace") if isinstance(output, bytes) else output


def audited(
    action_type: ActionType,
    target: Callable[..., str],
    new_text: Callable[..., str] | None = None,
):
    def decorate(func):
        @wraps(func)
        def wrapper(*args, rationale: str | None = None, **kwargs):
            session = current_session()
            name = target(*args, **kwargs)
            decision = session.policy.decide(action_type, name)
            event = dict(
                action_id=uuid.uuid4().hex,
                action_type=action_type,
                target=name,
                decision=decision,
                rationale=rationale,
            )
            if decision != Decision.ALLOWED:
                session.record(phase=Phase.DENIED, **event)
                raise ActionDenied(name)
            diff = file_diff(name, new_text(*args, **kwargs)) if new_text else None
            session.record(phase=Phase.STARTED, diff=diff, **event)
            try:
                result = func(*args, **kwargs)
            except BaseException as exc:
                session.record(phase=Phase.FINISHED, stderr=type(exc).__name__, **event)
                raise
            output = {}
            if isinstance(result, subprocess.CompletedProcess):
                output = dict(
                    exit_code=result.returncode,
                    stdout=_as_text(result.stdout),
                    stderr=_as_text(result.stderr),
                )
            session.record(phase=Phase.FINISHED, **output, **event)
            return result

        return wrapper

    return decorate