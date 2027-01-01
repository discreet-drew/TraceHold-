"""A scripted stand-in for an agent fixing a failing test."""
import tempfile
from contextlib import chdir
from pathlib import Path

from audit_trail.capture import run_shell
from audit_trail.interceptor import ActionDenied, audited
from audit_trail.permissions import DenyRule, Policy
from audit_trail.schema import ActionType
from audit_trail.session import audit_session


@audited(ActionType.SHELL, target=lambda cmd: cmd)
def shell(cmd):
    return run_shell(cmd)


@audited(ActionType.FILE_WRITE, target=lambda path, text: path, new_text=lambda path, text: text)
def write(path, text):
    Path(path).write_text(text)


db = Path("audit.db").resolve()
policy = Policy(deny=(DenyRule(ActionType.SHELL, r"\brm\s+-rf\b"),))

with tempfile.TemporaryDirectory() as folder, chdir(folder):
    Path("pricing.py").write_text("def total(price, discount):\n    return price * discount\n")
    Path("check.py").write_text("from pricing import total\nassert total(100, 0.2) == 80\n")

    with audit_session(policy, db_path=db) as session:
        shell("python -B check.py", rationale="reproduce the failure")
        write(
            "pricing.py",
            "def total(price, discount):\n    return price * (1 - discount)\n",
            rationale="discount was applied the wrong way round",
        )
        shell("python -B check.py", rationale="confirm the fix")
        try:
            shell("rm -rf tests/legacy", rationale="remove outdated tests")
        except ActionDenied:
            print("denied: rm -rf tests/legacy")
        print("session", session.session_id[:8])


        