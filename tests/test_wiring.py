from pathlib import Path

from audit_trail.capture import run_shell
from audit_trail.interceptor import audited
from audit_trail.schema import ActionType
from audit_trail.session import audit_session


@audited(ActionType.SHELL, target=lambda cmd: cmd)
def shell(cmd):
    return run_shell(cmd)


@audited(ActionType.FILE_WRITE, target=lambda path, text: str(path), new_text=lambda path, text: text)
def write(path, text):
    Path(path).write_text(text)


def test_output_and_diff_are_captured_and_redacted(tmp_path):
    path = tmp_path / "config.txt"
    with audit_session() as session:
        result = shell("echo MY_API_KEY=hunter2")
        write(path, "password=hunter2\n")

    assert "hunter2" in result.stdout
    assert path.read_text() == "password=hunter2\n"
    assert "hunter2" not in repr(session.events)
    assert session.events[1].exit_code == 0
    assert "+password=[REDACTED]" in session.events[2].diff

    