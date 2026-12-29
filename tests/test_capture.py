from audit_trail.capture import file_diff, run_shell, truncate


def test_capture(tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("old\n")
    diff = file_diff(path, "new\n")
    assert "-old" in diff and "+new" in diff
    assert path.read_text() == "old\n"

    result = run_shell("echo hi")
    assert (result.returncode, result.stdout.strip()) == (0, "hi")

    long = truncate("a" * 50 + "b" * 50, limit=10)
    assert long.startswith("aaaaa") and long.endswith("bbbbb") and "90 chars cut" in long

    