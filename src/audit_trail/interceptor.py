import uuid
from collections.abc import Callable
from functools import wraps

from audit_trail.schema import ActionType, Decision, Phase
from audit_trail.session import current_session


class ActionDenied(Exception):
    pass


def audited(action_type: ActionType, target: Callable[..., str]):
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
            session.record(phase=Phase.STARTED, **event)
            try:
                result = func(*args, **kwargs)
            except BaseException as exc:
                session.record(phase=Phase.FINISHED, stderr=type(exc).__name__, **event)
                raise
            session.record(phase=Phase.FINISHED, **event)
            return result

        return wrapper

    return decorate