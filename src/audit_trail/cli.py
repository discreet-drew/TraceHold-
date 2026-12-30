import argparse
import json
import sys
from pathlib import Path

from audit_trail.reader import list_sessions, load_events, open_readonly, verify

OK, ERROR, TAMPERED = 0, 1, 3 


def clean(text: str) -> str:
    """Make control characters visible so logged output can't drive the terminal."""
    return "".join(
        c if c.isprintable() or c in "\n\t" else repr(c)[1:-1] for c in text
    )


def one_line(text: str) -> str:
    return clean(text).replace("\n", "\\n")


def print_events(events: list[dict], detail: bool) -> None:
    for e in events:
        print(
            f"{e['seq']:>3}  {e['timestamp'][11:19]}  {e['action_type']:<10}"
            f"  {e['phase']:<8}  {e['decision']:<7}  {one_line(e['target'])}"
        )
        if not detail:
            continue
        for name in ("rationale", "exit_code", "diff", "stdout", "stderr"):
            if e[name] not in (None, ""):
                print(f"     {name}:")
                for line in clean(str(e[name])).split("\n"):
                    print(f"       {line}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="audit", description="Inspect the audit log.")
    parser.add_argument("--db", default="audit.db")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="list sessions")
    for name, help_text in (("show", "one line per event"), ("replay", "full detail")):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("session", help="session id or the start of it")
        sub.add_argument("--json", action="store_true")
        sub.add_argument("--limit", type=int)
        sub.add_argument("--offset", type=int, default=0)
    args = parser.parse_args(argv)

    if not Path(args.db).is_file():
        print(f"no database at {args.db}", file=sys.stderr)
        return ERROR
    conn = open_readonly(args.db)
    try:
        sessions = list_sessions(conn)
        if args.command == "list":
            for s in sessions:
                print(f"{s['session_id'][:8]}  {s['started_at'][:19]}  {s['events']} events")
            return OK
        matches = [s["session_id"] for s in sessions if s["session_id"].startswith(args.session)]
        if len(matches) != 1:
            print(f"{len(matches)} sessions match {args.session!r}", file=sys.stderr)
            return ERROR
        events = load_events(conn, matches[0])
    finally:
        conn.close()

    problem = verify(events)  
    end = None if args.limit is None else args.offset + args.limit
    page = events[args.offset:end]
    if args.json:
        print(json.dumps(page, indent=2))
    else:
        print_events(page, detail=args.command == "replay")
    print(f"chain: {problem or 'OK'}", file=sys.stderr)
    return TAMPERED if problem else OK


if __name__ == "__main__":
    sys.exit(main())

