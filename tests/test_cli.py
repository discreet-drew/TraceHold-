from audit_trail.cli import clean, main
from audit_trail.session import audit_session


def test_show_and_exit_codes(capsys):
    assert main(["list"]) == 1  
    with audit_session() as session:
        session.record(
            action_id="a1", phase="started", action_type="shell",
            target="ls", decision="allowed",
        )
    assert main(["show", session.session_id[:8]]) == 0
    assert "ls" in capsys.readouterr().out
    assert main(["show", "nope"]) == 1
    assert clean("\x1b[2J") == "\\x1b[2J"


    