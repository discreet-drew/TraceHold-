import pytest

from audit_trail.redact import redact

AWS = "AKIA" + "A" * 16
GITHUB = "ghp_" + "b" * 36


@pytest.mark.parametrize(
    "text, secret",
    [
        (f"key is {AWS}", AWS),
        (f"push with {GITHUB}", GITHUB),
        ("Authorization: Bearer abc.def-123", "abc.def-123"),
        ("MY_API_KEY=hunter2", "hunter2"),
        ('{"password": "hunter2"}', "hunter2"),
        ("postgres://admin:hunter2@db/app", "hunter2"),
    ],
)
def test_secret_removed(text, secret):
    assert secret not in redact(text)


def test_ordinary_text_unchanged():
    assert redact("pytest -q passed") == "pytest -q passed"


