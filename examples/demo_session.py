from audit_trail.capture import run_shell
from audit_trail.interceptor import ActionDenied, audited
from audit_trail.permissions import DenyRule, Policy
from audit_trail.schema import ActionType
from audit_trail.session import audit_session


@audited(ActionType.SHELL, target=lambda cmd: cmd)
def shell(cmd):
    return run_shell(cmd)


policy = Policy(deny=(DenyRule(ActionType.SHELL, r"\brm\s+-rf\b"),))
with audit_session(policy) as session:
    shell("echo hello", rationale="check the shell works")
    try:
        shell("rm -rf build", rationale="clean up")
    except ActionDenied:
        print("denied as expected")
    print("session", session.session_id[:8])

