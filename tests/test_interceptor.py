import pytest

from audit_trail.interceptor import ActionDenied, audited
from audit_trail.permissions import DenyRule, Policy
from audit_trail.schema import ActionType
from audit_trail.session import audit_session


def test_denied_never_runs_and_errors_pass_through():
    ran = []

    @audited(ActionType.SHELL, target=lambda cmd: cmd)
    def run(cmd):
        ran.append(cmd)
        raise ValueError("boom")

    policy = Policy(deny=(DenyRule(ActionType.SHELL, "rm"),))
    
    with audit_session(policy) as session:
        with pytest.raises(ActionDenied):
            run("rm x")
        with pytest.raises(ValueError):
            run("ls", rationale="look around")

    assert ran == ["ls"]
    assert [e.phase for e in session.events] == ["denied", "started", "finished"]
    assert session.events[-1].stderr == "ValueError"