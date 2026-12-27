"""What an event from the VM may look like, and the one way events are stored.

Shared by the agent API (HTTP), the receiver (serial port) and the fake internet. Everything the
VM sends is untrusted: it is checked here before it reaches the database, the rules or a report.
"""

import re
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints

MAX_EVENTS = 200_000  # per analysis; more is a flood meant to fill the disk or slow the host down
# Control characters can rewrite a terminal; bidirectional marks can make "gpj.exe" look like
# "exe.jpg". Neither is ever needed in a name or a path, so they become a visible "?".
HIDDEN = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
SURROGATE = re.compile("[\ud800-\udfff]")
SERIAL_RUNS = set()  # analyses whose agent speaks through the serial port: the HTTP API must not take them


def visible(text):
    return HIDDEN.sub("?", text)


def _mend(value):
    """Windows allows half a Unicode pair in a file name; it cannot be stored, so it is replaced."""
    return SURROGATE.sub("\ufffd", value) if isinstance(value, str) else value


def _text(limit):
    return Annotated[str, BeforeValidator(_mend), StringConstraints(max_length=limit), AfterValidator(visible)]


Kind = Literal[
    "process_start", "process_end", "net_connect", "dns_query", "file_create",
    "file_delete", "reg_key", "reg_value", "remote_thread", "metrics",
    # from a task: the sample's own life, the test folder before and during the run
    "sample_start", "sample_exit", "sample_error", "baseline_file", "fs_change", "file_access",
    "sensor_status",  # the agent's own checks: Sysmon stopped, a log cleared
]
# NaN and infinity are not JSON: stored once, they would break every report of the analysis.
Value = _text(32_768) | int | Annotated[float, Field(allow_inf_nan=False)] | bool | None


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    ts: _text(40)
    pid: Annotated[int, Field(ge=0, le=2**32)] | None = None
    ppid: Annotated[int, Field(ge=0, le=2**32)] | None = None
    image: _text(1024) | None = None
    data: Annotated[dict[_text(64), Value], Field(max_length=40)] = {}


class Hello(BaseModel):
    computer: _text(255) = ""
    windows: _text(255) = ""
    agent: _text(40) = ""


def sensor(what, ts, **data):
    """An event the host itself writes about the monitoring."""
    return {"kind": "sensor_status", "ts": ts, "pid": None, "ppid": None, "image": None,
            "data": {"what": what, **data}}


def within_limit(events, already, limit=None):
    """The events that may still be stored; the last one allowed says that the rest was dropped."""
    room = (MAX_EVENTS if limit is None else limit) - already
    if room <= 0 or not events:
        return []  # the analysis already says so
    if len(events) >= room:
        return events[:room - 1] + [sensor("events_limit_reached", events[-1]["ts"])]
    return events


def event_store(db, live, detector):
    """Returns store(analysis id, events): save them, show them live and run the rules."""
    def store(analysis_id, events):
        stored = db.add_events(analysis_id, events)
        if stored:
            live.publish(analysis_id, {"type": "events", "events": stored})
            found = detector.feed(analysis_id, stored)
            if found:
                live.publish(analysis_id, {"type": "detections", **found})
    return store


def agent_connected(db, live, hello):
    """An agent said hello: the waiting analysis is now running. Returns it, or None."""
    task = db.claim_waiting()
    if task:
        db.log_step(task["id"], "agent_connected", computer=hello.computer, windows=hello.windows,
                    agent=hello.agent or None)
        live.publish(task["id"], {"type": "analysis", "analysis": task})
    return task
