import pytest

from audit_trail.session import audit_session, current_session


def test_session_is_scoped_and_nests():
    with audit_session() as outer:
        with audit_session() as inner:
            assert current_session() is inner
        assert current_session() is outer
    with pytest.raises(RuntimeError):
        current_session()