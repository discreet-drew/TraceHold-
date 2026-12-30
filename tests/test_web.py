from fastapi.testclient import TestClient

from audit_trail.session import audit_session
from audit_trail.web.app import app


def test_timeline_escapes_logged_text():
    with audit_session() as session:
        session.record(
            action_id="a1", phase="started", action_type="shell",
            target="<script>alert(1)</script>", decision="allowed",
        )
    client = TestClient(app, base_url="http://127.0.0.1")
    assert session.session_id[:8] in client.get("/").text
    page = client.get(f"/sessions/{session.session_id}").text
    assert "&lt;script&gt;" in page and "<script>alert" not in page
    assert client.get("/sessions/nope").status_code == 404


    