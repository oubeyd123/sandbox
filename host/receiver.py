"""Reads what the agent in the VM writes to its serial port. All of it is hostile data.

QEMU connects the VM's COM1 to a Unix socket that this module listens on, so listen() comes before
the VM starts. One JSON object per line: a hello with number 0, then events numbered 1, 2, 3...

Nothing is ever written to the socket. A line that cannot be used is counted and skipped; any line
that is unusable, missing or repeated puts an "events_lost" event in the analysis, and with that
the run can no longer be called clean.
"""

import hashlib
import json
import os
import pwd
import select
import socket
import struct
import threading
import time
from pathlib import Path

import config
import event_schema
from db import now
from event_schema import Event, Hello, visible

MAX_LINE = 64 * 1024  # bytes, without the line end
MAX_BYTES = 256 * 1024 * 1024  # per run
MAX_JUMP = 1_000_000  # a number further ahead than this is a damaged line, not a gap
BATCH, BATCH_SECONDS = 500, 0.2
DRAIN_SECONDS = 10  # at the end, for what is still in the socket
QUIET_SECONDS = 0.5  # at the end, without a disconnect: nothing more is coming


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


class Lines:
    """Cuts the stream into lines; an over-long one comes out as None and is not kept in memory."""

    def __init__(self):
        self.rest, self.skipping = b"", False

    def feed(self, data):
        *lines, self.rest = (self.rest + data).split(b"\n")
        out = []
        for line in lines:
            if self.skipping:  # the end of a line that was too long
                self.skipping = False
            else:
                out.append(line if len(line) <= MAX_LINE else None)
        if self.skipping:
            self.rest = b""
        elif len(self.rest) > MAX_LINE:
            self.rest, self.skipping = b"", True
            out.append(None)
        return out


class Protocol:
    """Checks each line and its number. Knows nothing of sockets or the database."""

    def __init__(self, run_id):
        self.run_id = str(run_id)
        self.connected = False  # a valid hello for this run has arrived
        self.refused = None  # why a hello was not accepted
        self.next = 0
        self.lines = self.bad = self.missing = self.repeated = self.extra_hellos = 0

    @property
    def lost(self):
        return self.bad + self.missing + self.repeated + self.extra_hellos

    def read(self, line):
        """Returns a Hello, an event as a dict, or None if the line gave nothing."""
        if line is not None and not line.strip():
            return None  # an empty line holds nothing that could be lost
        self.lines += 1
        try:
            if line is None:
                raise ValueError("too long")
            item = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
            number, kind = item["n"], item["type"]
            if type(number) is not int or not 0 <= number <= self.next + MAX_JUMP:
                raise ValueError("bad number")
            if kind == "hello":
                return self._hello(number, item)
            if kind != "event" or not self.connected:
                raise ValueError("unknown type, or an event before the hello")
            if number < self.next:
                self.repeated += 1
                return None
            self.missing += number - self.next
            self.next = number + 1
            return Event.model_validate(item["event"]).model_dump()
        except (ValueError, KeyError, TypeError, RecursionError):  # ValidationError is a ValueError
            self.bad += 1
            return None

    def _hello(self, number, item):
        if item.get("v") != 1 or item.get("run") != self.run_id:
            self.refused = visible(event_schema.SURROGATE.sub("?", f"version {item.get('v')!r}, run {item.get('run')!r}"[:100]))
            raise ValueError("a hello for something else")
        hello = Hello.model_validate({k: item[k] for k in ("computer", "windows", "agent") if k in item})
        if self.connected:
            self.extra_hellos += 1  # the agent started again: what it had not sent yet is gone
        else:
            self.missing += number
        self.next = number + 1
        first, self.connected = not self.connected, True
        return hello if first else None


def qemu_uids():
    """Accounts that may connect: the one QEMU runs as, and our own (the simulator)."""
    found = {os.getuid()}
    for name in ("libvirt-qemu", "qemu"):
        try:
            found.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            pass
    return found


class Receiver:
    """Listens for one run's VM in its own thread.

    listen() → the VM runs → expect_end() just before its power is cut → stop() returns the numbers.
    """

    def __init__(self, db, live, store, analysis_id, path, uids=None):
        self.db, self.live, self.store = db, live, store
        self.analysis_id, self.path = analysis_id, str(path)
        self.uids = qemu_uids() if uids is None else set(uids)
        self.protocol = Protocol(analysis_id)
        self.error = None  # why receiving broke, if it did
        self.received = self.events = self.strangers = 0
        self.evidence = config.DATA / "evidence" / f"{int(analysis_id)}.jsonl"
        self._hash = hashlib.sha256()
        self._lines, self._pending, self._pending_since = Lines(), [], 0.0
        self._file = self._server = self._thread = self._result = None
        self._ending, self._stopping = threading.Event(), threading.Event()
        self._told, self._full, self._cut = 0, False, False

    def listen(self):
        self._server = socket.socket(socket.AF_UNIX)
        try:
            self._server.bind(self.path)
            os.chmod(self.path, 0o666)  # QEMU has another account; the peer check below decides
            self._server.listen(1)
            self.evidence.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(os.open(self.evidence, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb")
        except OSError:
            self._server.close()
            raise
        event_schema.SERIAL_RUNS.add(self.analysis_id)
        self._thread = threading.Thread(target=self._run, name=f"receiver-{self.analysis_id}", daemon=True)
        self._thread.start()

    def expect_end(self):
        """The power is about to be cut: from now on a disconnect or half a line is no loss."""
        self._ending.set()

    def stop(self):
        """Take in what is still in the socket, then close. Returns the numbers of the run."""
        if self._result is not None:
            return self._result
        self._ending.set()
        self._stopping.set()
        self._thread.join(DRAIN_SECONDS + 20)
        if self._thread.is_alive():
            self.error = self.error or "the receiver did not stop"
        event_schema.SERIAL_RUNS.discard(self.analysis_id)
        p = self.protocol
        self._result = {"connected": p.connected, "lines": p.lines, "bad": p.bad, "missing": p.missing,
                        "repeated": p.repeated, "extra_hellos": p.extra_hellos, "events": self.events,
                        "bytes": self.received, "limit_reached": self._full, "cut_last_line": self._cut,
                        "refused_connections": self.strangers, "evidence": self.evidence.name,
                        "sha256": self._hash.hexdigest(), "error": self.error}
        return self._result

    # Everything below runs in the thread.

    def _run(self):
        link = None
        try:
            link = self._accept()
            if link:
                self._read(link)
            self._flush()
            self._tell_lost(last=True)
        except Exception as error:  # a full disk, a locked database: the run must not look complete
            self.error = f"{type(error).__name__}: {error}"
            try:
                self.store(self.analysis_id, [event_schema.sensor("events_lost", now(), cause="receiver error")])
            except Exception:
                pass  # self.error tells it too
        finally:
            for item in (link, self._server, self._file):
                try:
                    if item:
                        item.close()
                except OSError as error:
                    self.error = self.error or str(error)

    def _accept(self):
        while True:
            ending = self._stopping.is_set()  # asked first: a VM that connected just before still gets read
            if not select.select([self._server], [], [], 0 if ending else 0.2)[0]:
                if ending:
                    return None
                continue
            link, _ = self._server.accept()
            _, uid, _ = struct.unpack("3i", link.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid in self.uids:
                self._server.close()  # one connection per run
                return link
            link.close()
            self.strangers += 1
            if self.strangers == 1:
                self.db.log_step(self.analysis_id, "connection_refused", uid=uid)

    def _read(self, link):
        link.setblocking(False)
        deadline = quiet = None
        while True:
            if self._stopping.is_set():
                deadline = deadline or time.monotonic() + DRAIN_SECONDS
                if time.monotonic() > deadline:
                    self.protocol.bad += 1  # there was more, and it was not read
                    return
            data = None
            if select.select([link], [], [], 0.05 if self._pending or deadline else 0.2)[0]:
                try:
                    data = link.recv(65536)
                except (BlockingIOError, InterruptedError):
                    pass
                except OSError:
                    data = b""  # reset: the same as a disconnect
            if data:
                quiet = None
                self._take(data)
            elif data == b"":
                self._disconnected()
                return
            elif deadline:
                quiet = quiet or time.monotonic()
                if time.monotonic() - quiet > QUIET_SECONDS:
                    self._cut = bool(self._lines.rest)
                    return
            if self._pending and (len(self._pending) >= BATCH or time.monotonic() - self._pending_since > BATCH_SECONDS):
                self._flush()
            self._tell_lost()

    def _disconnected(self):
        self._cut = bool(self._lines.rest or self._lines.skipping)
        if not self._ending.is_set():
            self.protocol.bad += 1  # the VM went away, and nobody here asked it to
            self.db.log_step(self.analysis_id, "vm_disconnected")

    def _take(self, data):
        room = MAX_BYTES - self.received
        self.received += len(data)
        if room <= 0:
            return  # still read, so that the VM does not hang, but not kept
        self._file.write(data[:room])
        self._hash.update(data[:room])
        for line in self._lines.feed(data[:room]):
            found = self.protocol.read(line)
            if isinstance(found, Hello):
                if not event_schema.agent_connected(self.db, self.live, found):
                    self.protocol.bad += 1  # the run is already over
            elif found and not self._full:
                if not self._pending:
                    self._pending_since = time.monotonic()
                self._pending.append(found)
                if len(self._pending) >= BATCH:
                    self._flush()
        if len(data) >= room and not self._full:
            self._flush()
            self._full = True
            self.store(self.analysis_id, [event_schema.sensor("events_limit_reached", now())])

    def _flush(self):
        events, self._pending = event_schema.within_limit(self._pending, self.events), []
        if events:
            self.events += len(events)
            self._full = self._full or self.events >= event_schema.MAX_EVENTS
            self.store(self.analysis_id, events)

    def _tell_lost(self, last=False):
        """At once for the first loss, then only the total at the end: a flood of bad lines is one event."""
        p = self.protocol
        if p.lost > self._told and (last or not self._told):
            self._told = p.lost
            self.store(self.analysis_id, [event_schema.sensor(
                "events_lost", now(), unusable=p.bad, missing=p.missing, repeated=p.repeated,
                restarts=p.extra_hellos)])


def socket_folder(analysis_id):
    """Where a run without a VM (the simulator) gets its socket."""
    folder = Path(config.DATA) / "serial" / str(int(analysis_id))
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "events.sock"
    path.unlink(missing_ok=True)
    return path
