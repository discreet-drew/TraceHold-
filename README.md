# Tracehold

An append-only, hash-chained audit log for AI coding agent tool calls.

## Architecture

```

<img width="1113" height="558" alt="Trace holder System design" src="https://github.com/user-attachments/assets/53caeaa4-30df-4eb6-81e6-8e4c84d8fbd9" />



```

## Setup

Requires Python 3.11+.

```
python -m venv .venv
.venv\Scripts\Activate.ps1      # macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

## Usage

```
python examples/demo_session.py
audit list
audit show <id>
audit replay <id>
uvicorn audit_trail.web.app:app --host 127.0.0.1
```

`audit` reads `audit.db` in the current folder; use `audit --db PATH list` for another.
Exit codes: 0 OK, 1 not found, 2 bad usage, 3 chain broken.

## Limitations

- Records only calls made through `@audited`. It is not a sandbox.
- Deny rules are regular expressions and can be bypassed.
- Secret redaction is best effort.
- The chain cannot detect removed newest events, or a fully rewritten log,
  without a trusted copy of the latest hash. The CLI does not yet save one.
- No interactive "prompt" decision, async tools or built-in HTTP capture.
- The web viewer has no login and is for local use only.
