import difflib
import hashlib
import subprocess
from pathlib import Path

LIMIT = 4000


def truncate(text: str, limit: int = LIMIT) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    digest = hashlib.sha256(text.encode(errors="replace")).hexdigest()
    cut = len(text) - 2 * half
    return f"{text[:half]}\n[{cut} chars cut, sha256={digest}]\n{text[-half:]}"


def file_diff(path: str | Path, new_text: str) -> str:
    path = Path(path)
    old_text = path.read_text(errors="replace") if path.exists() else ""
    lines = difflib.unified_diff(
        old_text.splitlines(),
        new_text.splitlines(),
        fromfile=f"a/{path.name}",
        tofile=f"b/{path.name}",
        lineterm="",
    )
    return "\n".join(lines)


def run_shell(command: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
    )

