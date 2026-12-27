from audit_trail.permissions import DenyRule, Policy
from audit_trail.schema import ActionType, Decision


def test_deny_rules():
    policy = Policy(deny=(DenyRule(ActionType.SHELL, r"\brm\s+-rf\b"),))
    assert policy.decide(ActionType.SHELL, "rm -rf build") == Decision.DENIED
    assert policy.decide(ActionType.SHELL, "ls") == Decision.ALLOWED
    assert policy.decide(ActionType.FILE_WRITE, "rm -rf notes.txt") == Decision.ALLOWED


    