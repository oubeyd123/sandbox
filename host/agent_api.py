"""The API the guest agent calls. Everything it sends is untrusted.

Listens on the host-only network only. Every request needs the agent token, and everything
about one session (the sample, the events) also needs that session's own token, given in the
reply to the hello. A program in the VM that reads the agent token from disk can therefore not
send events into a running analysis.
"""

import hmac
import secrets
import threading
import time
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

import event_schema
import rules
from event_schema import MAX_EVENTS, Event, Hello, visible  # noqa: F401  (visible: used by fakenet.py)

MAX_BODY = 1_000_000
HELLO_SECONDS = 1.0   # at most one hello per second
ACTIVE = {"monitoring", "running"}  # statuses that accept events

clock = time.monotonic  # replaced in tests


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: Annotated[list[Event], Field(max_length=2000)]


def create_app(db, live, token, detector=None):
    detector = detector or rules.Detector(db)
    store = event_schema.event_store(db, live, detector)

    def check_token(x_agent_token: Annotated[str, Header()] = ""):
        if not hmac.compare_digest(x_agent_token.encode(), token.encode()):
            raise HTTPException(401)

    app = FastAPI(dependencies=[Depends(check_token)], docs_url=None, redoc_url=None,
                  openapi_url=None)
    sessions = {}  # analysis id → its session token; in memory, so a host restart ends them all
    counts = {}    # analysis id → events stored by this process
    last_hello = [0.0]
    hello_lock = threading.Lock()

    def open_session(analysis_id):
        sessions[analysis_id] = secrets.token_urlsafe(32)
        return sessions[analysis_id]

    def check_session(analysis_id, given):
        expected = sessions.get(analysis_id)
        if not expected or not hmac.compare_digest((given or "").encode(), expected.encode()):
            raise HTTPException(404)  # the agent then says hello again

    @app.middleware("http")
    async def limit_size(request: Request, call_next):
        # Checked before FastAPI reads the body. Chunked bodies have no length: refused too.
        length = request.headers.get("content-length", "")
        if request.method == "POST" and not (length.isdecimal() and int(length) <= MAX_BODY):
            return Response(status_code=413 if length.isdecimal() else 411)
        return await call_next(request)

    @app.post("/agent/hello")
    def hello(body: Hello):
        with hello_lock:
            if clock() - last_hello[0] < HELLO_SECONDS:
                raise HTTPException(429)  # the real agent says hello once per boot or after an error
            last_hello[0] = clock()
        if db.has_running_scan():
            # A scan's agent already has its session. Another hello now comes from the sample,
            # which may have read the agent token: it gets nothing, and no new session is made.
            raise HTTPException(409)
        if event_schema.SERIAL_RUNS:
            raise HTTPException(409)  # the waiting scan belongs to a VM that reports by serial port
        for ended in db.end_monitoring():
            detector.forget(ended)
            live.publish(ended, {"type": "analysis", "analysis": db.get_analysis(ended)})
        task = event_schema.agent_connected(db, live, body)
        if task:
            return {"analysis_id": task["id"], "session": open_session(task["id"]), "task": {
                "sample_name": task["file_name"], "sha256": task["sha256"],
                "timeout": task["timeout_s"], "test_folder": task["test_folder"],
                "as_admin": bool(task.get("as_admin"))}}
        analysis = db.start_monitoring()
        return {"analysis_id": analysis["id"], "session": open_session(analysis["id"]), "task": None}

    @app.get("/agent/tasks/{analysis_id}/sample")
    def sample(analysis_id: int, x_session_token: Annotated[str, Header()] = ""):
        check_session(analysis_id, x_session_token)
        analysis = db.get_analysis(analysis_id)
        if not analysis or analysis["status"] != "running" or not analysis["sample_file"]:
            raise HTTPException(404)
        return FileResponse(analysis["sample_file"], media_type="application/octet-stream")

    @app.post("/agent/tasks/{analysis_id}/events", status_code=204)
    def events(analysis_id: int, batch: Batch, x_session_token: Annotated[str, Header()] = ""):
        check_session(analysis_id, x_session_token)
        analysis = db.get_analysis(analysis_id)
        if not analysis or analysis["status"] not in ACTIVE:
            raise HTTPException(404)  # the agent then says hello again
        already = counts.get(analysis_id, 0)
        events = event_schema.within_limit([e.model_dump() for e in batch.events], already, MAX_EVENTS)
        counts[analysis_id] = already + len(events)
        store(analysis_id, events)
        return Response(status_code=204)

    return app
