import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from audit_trail.reader import list_sessions, load_events, open_readonly, verify

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")
app = FastAPI()
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


def read(query, *args):
    path = Path(os.environ.get("AUDIT_DB", "audit.db"))
    if not path.is_file():
        return []
    conn = open_readonly(path)
    try:
        return query(conn, *args)
    finally:
        conn.close()


@app.get("/")
def index(request: Request):
    return templates.TemplateResponse(
        request, "index.html", {"sessions": read(list_sessions)}
    )


@app.get("/sessions/{session_id}")
def timeline(request: Request, session_id: str):
    events = read(load_events, session_id)
    if not events:
        raise HTTPException(404, "session not found")
    return templates.TemplateResponse(
        request, "timeline.html", {"events": events, "problem": verify(events)}
    )


