import pytest

@pytest.fixture(autouse=True)
def isolated_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    