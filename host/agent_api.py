"""The API the guest agent calls. Everything it sends is untrusted.

Listens on the host-only network only. Every request needs the agent token, and everything
about one session (the sample, the events) also needs that session's own token, given in the
reply to the hello. A program in the VM that reads the agent token from disk can therefore not
send events into a running analysis.
"""

import hmac
import re
import secrets
import threading
import time
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

import rules

MAX_BODY = 1_000_000
MAX_EVENTS = 200_000  # per analysis; more is a flood meant to fill the disk or slow the host down
HELLO_SECONDS = 1.0   # at most one hello per second
# Control characters can rewrite a terminal; bidirectional marks can make "gpj.exe" look like
# "exe.jpg". Neither is ever needed in a name or a path, so they become a visible "?".
HIDDEN = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


clock = time.monotonic  # replaced in tests


def visible(text):
    return HIDDEN.sub("?", text)


Kind = Literal[
    "process_start", "process_end", "net_connect", "dns_query", "file_create",
    "file_delete", "reg_key", "reg_value", "remote_thread", "metrics",
    # from a task: the sample's own life, the test folder before and during the run
    "sample_start", "sample_exit", "sample_error", "baseline_file", "fs_change", "file_access",
    "sensor_status",  # the agent's own checks: Sysmon stopped, a log cleared
]
ACTIVE = {"monitoring", "running"}  # statuses that accept events
Text = Annotated[str, StringConstraints(max_length=32_768), AfterValidator(visible)]
Value = Text | int | float | bool | None


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    ts: Annotated[str, StringConstraints(max_length=40), AfterValidator(visible)]
    pid: Annotated[int, Field(ge=0, le=2**32)] | None = None
    ppid: Annotated[int, Field(ge=0, le=2**32)] | None = None
    image: Annotated[str, StringConstraints(max_length=1024), AfterValidator(visible)] | None = None
    data: Annotated[dict[Annotated[str, StringConstraints(max_length=64), AfterValidator(visible)], Value],
                    Field(max_length=40)] = {}


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: Annotated[list[Event], Field(max_length=2000)]


class Hello(BaseModel):
    computer: Annotated[str, StringConstraints(max_length=255), AfterValidator(visible)] = ""
    windows: Annotated[str, StringConstraints(max_length=255), AfterValidator(visible)] = ""


def create_app(db, live, token, detector=None):
    detector = detector or rules.Detector(db)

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
        for ended in db.end_monitoring():
            detector.forget(ended)
            live.publish(ended, {"type": "analysis", "analysis": db.get_analysis(ended)})
        task = db.claim_waiting()
        if task:
            db.log_step(task["id"], "agent_connected", computer=body.computer, windows=body.windows)
            live.publish(task["id"], {"type": "analysis", "analysis": task})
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
        events = [e.model_dump() for e in batch.events]
        room = MAX_EVENTS - counts.get(analysis_id, 0)
        if room <= 0:
            return Response(status_code=204)  # dropped; the analysis already says so
        if len(events) >= room:
            events = events[:room - 1] + [{"kind": "sensor_status", "ts": events[-1]["ts"], "pid": None,
                                           "ppid": None, "image": None, "data": {"what": "events_limit_reached"}}]
        counts[analysis_id] = counts.get(analysis_id, 0) + len(events)
        stored = db.add_events(analysis_id, events)
        if stored:
            live.publish(analysis_id, {"type": "events", "events": stored})
            found = detector.feed(analysis_id, stored)
            if found:
                live.publish(analysis_id, {"type": "detections", **found})
        return Response(status_code=204)

    return app
