"""The way out of a VM without a network: the job disc in, COM1 out.

The host puts the sample and job.json on a read-only disc labelled SBXJOB. The agent answers with
numbered JSON lines on COM1 and never reads from the port. Windows gives a serial port to one
program at a time, so the agent opens it before the sample starts and keeps it until power-off.
Only open_port and find_disc need Windows; everything else can be tested anywhere.
"""

import hashlib
import json
import logging
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

LABEL = "SBXJOB"
PORT = r"\\.\COM1"
VERSION = "1.5.0"  # of the agent, for the report
MAX_LINE = 60_000   # bytes for one event; the host refuses lines of 64 KiB
MAX_TEXT = 32_768   # characters in one text field, the host's limit
MAX_IMAGE = 1024
MAX_EVENTS = 20_000             # waiting to be sent; the oldest are dropped first
MAX_BYTES = 32 * 1024 * 1024    # the same, in memory
MAX_SAMPLE = 1024 * 1024 * 1024
KEEP = {"sample_start", "sample_exit", "sample_error"}  # never dropped: without them there is no result
SEPARATORS = (",", ":")  # no spaces: the port may be slow


# ---- events to lines ---------------------------------------------------------------------------

def clean(text, limit=MAX_TEXT):
    """Text that is valid UTF-8 and at most limit characters. Windows names may hold half a pair."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return text[:limit]


def encode_event(event):
    """One event as compact JSON bytes of at most MAX_LINE, shortening its longest texts if needed."""
    data, cut = {}, False
    for key, value in (event.get("data") or {}).items():
        if isinstance(value, str):
            cut = cut or len(value) > MAX_TEXT
            value = clean(value)
        elif value is not None and not isinstance(value, (int, float)):
            value = clean(str(value))
        data[clean(str(key), 64)] = value
    image = event.get("image")
    if image is not None:
        cut = cut or len(image) > MAX_IMAGE
        image = clean(image, MAX_IMAGE)
    out = {"kind": event["kind"], "ts": clean(event.get("ts") or "", 40), "pid": event.get("pid"),
           "ppid": event.get("ppid"), "image": image, "data": data}
    while True:
        if cut:
            data["truncated"] = True
        body = json.dumps(out, ensure_ascii=False, separators=SEPARATORS).encode("utf-8")
        if len(body) <= MAX_LINE:
            return body
        longest = max((k for k, v in data.items() if isinstance(v, str)), key=lambda k: len(data[k]))
        data[longest] = data[longest][:len(data[longest]) // 2]
        cut = True


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Sender(threading.Thread):
    """Writes lines to the port from its own thread, so collecting never waits for the slow port.

    port needs one method, write(bytes), which returns when everything is written.
    """

    def __init__(self, port, run, computer, windows, max_events=MAX_EVENTS, max_bytes=MAX_BYTES):
        super().__init__(daemon=True)
        self.port, self.max_events, self.max_bytes = port, max_events, max_bytes
        self.hello = {"type": "hello", "v": 1, "run": run, "computer": clean(computer, 255),
                      "windows": clean(windows, 255), "agent": VERSION}
        self.number = 0
        self.queue = deque()  # (kind, event for a heartbeat or its encoded bytes, size)
        self.bytes = 0
        self.waiting = 0      # events in the queue that are not heartbeats
        self.lost = 0         # dropped and not yet reported
        self.ready = threading.Condition()

    def put(self, events):
        items = []
        for event in events:
            try:
                body = encode_event(event)
            except Exception:  # one strange event must not stop the others
                logging.exception("An event could not be written as JSON")
                with self.ready:
                    self.lost += 1
                continue
            beat = event["kind"] == "metrics"
            items.append((event["kind"], event if beat else body, len(body)))
        with self.ready:
            for item in items:
                self.queue.append(item)
                self.bytes += item[2]
                self.waiting += item[0] != "metrics"
            self._drop()
            self.ready.notify()

    def _drop(self):
        kept = []
        while self.queue and (len(self.queue) + len(kept) > self.max_events or self.bytes > self.max_bytes):
            item = self.queue.popleft()
            if item[0] in KEEP:
                kept.append(item)
                continue
            self.bytes -= item[2]
            if item[0] != "metrics":
                self.waiting -= 1
                self.lost += 1
        self.queue.extendleft(reversed(kept))

    def next_body(self):
        """The next event to send, as bytes. Waits until there is one."""
        with self.ready:
            while not self.queue and not self.lost:
                self.ready.wait()
            if self.lost:
                count, self.lost = self.lost, 0
                logging.warning("%s events were dropped before they could be sent", count)
                return encode_event({"kind": "sensor_status", "ts": utc_now(),
                                     "data": {"what": "events_lost", "count": count}})
            kind, body, size = self.queue.popleft()
            self.bytes -= size
            if kind != "metrics":
                self.waiting -= 1
                return body
            # Decided now, not when it was made: the host must wait while later events are queued.
            behind = bool(body["data"].get("behind")) or self.waiting > 0
            return encode_event({**body, "data": {**body["data"], "behind": behind}})

    def send_line(self, rest):
        self.port.write(b'{"n":%d,' % self.number + rest + b"}\n")
        self.number += 1

    def send_hello(self):
        self.send_line(json.dumps(self.hello, ensure_ascii=False, separators=SEPARATORS).encode("utf-8")[1:-1])

    def run(self):
        try:
            self.send_hello()
            while True:
                self.send_line(b'"type":"event","event":' + self.next_body())
        except Exception:  # the host then sees the heartbeat stop
            logging.exception("Sending stopped")


# ---- the serial port ---------------------------------------------------------------------------

class SerialPort:
    """COM1 through pywin32, 115200 8N1 without flow control. Only written to, never closed."""

    CHUNK = 4096

    def __init__(self, name=PORT):
        import win32con
        import win32file
        self.api = win32file
        # Share mode 0: nobody else can open the port while this handle exists.
        self.handle = win32file.CreateFile(name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                           win32con.OPEN_EXISTING, win32con.FILE_ATTRIBUTE_NORMAL, None)
        try:
            win32file.SetupComm(self.handle, 4096, 65536)
            state = win32file.GetCommState(self.handle)
            state.BaudRate, state.ByteSize, state.Parity, state.StopBits = 115200, 8, 0, 0
            state.fOutxCtsFlow = state.fOutxDsrFlow = state.fAbortOnError = 0
            state.fOutX = state.fInX = 0
            state.fDtrControl = state.fRtsControl = 1  # on, not used for flow control
            win32file.SetCommState(self.handle, state)
            # A write gives up after 5 s and says how much it wrote; write() then goes on.
            win32file.SetCommTimeouts(self.handle, (0, 0, 0, 0, 5000))
        except Exception:
            self.handle.Close()
            raise

    def write(self, data):
        failed = 0
        while data:
            try:
                _, count = self.api.WriteFile(self.handle, data[:self.CHUNK])
            except Exception as error:
                if failed % 60 == 0:
                    logging.error("COM1 did not accept data: %s", error)
                failed, count = failed + 1, 0
                time.sleep(0.5)
                try:
                    self.api.ClearCommError(self.handle)
                except Exception:
                    pass  # the next write tells
            data = data[count:]
            if not count:
                time.sleep(0.05)


def open_port(name=PORT, pause=2, opener=SerialPort):
    """Open the port, trying for ever: without it nothing may be started."""
    tries = 0
    while True:
        try:
            port = opener(name)
            logging.info("COM1 is open")
            return port
        except Exception as error:
            if tries % 15 == 0:
                logging.error("COM1 cannot be opened, trying again: %s", error)
            tries += 1
            time.sleep(pause)


# ---- the job disc ------------------------------------------------------------------------------

def find_disc(label=LABEL):
    """The CD drive ("D:\\") holding a disc with this label, or None."""
    import win32api
    import win32file
    win32api.SetErrorMode(0x8001)  # an empty drive must not open a message box
    for drive in win32api.GetLogicalDriveStrings().split("\0"):
        if not drive or win32file.GetDriveType(drive) != 5:  # 5: CD drive
            continue
        try:
            if win32api.GetVolumeInformation(drive)[0].upper() == label:
                return drive
        except Exception:  # empty, or not ready yet
            continue
    return None


def wait_for_disc(seconds=90, pause=1, finder=find_disc):
    end = time.monotonic() + seconds
    while True:
        try:
            drive = finder()
        except Exception as error:
            logging.warning("Could not look for the job disc: %s", error)
            drive = None
        if drive or time.monotonic() >= end:
            return drive
        time.sleep(pause)


def read_file(path, limit, tries=5, pause=1):
    """The whole file; a drive that is still starting gets a few chances."""
    for attempt in range(tries):
        try:
            with open(path, "rb") as file:
                content = file.read(limit + 1)
            break
        except OSError:
            if attempt == tries - 1:
                raise
            time.sleep(pause)
    if len(content) > limit:
        raise ValueError(f"{Path(path).name} is too large")
    return content


def read_job(drive, **options):
    job = json.loads(read_file(Path(drive) / "job.json", 65_536, **options).decode("utf-8-sig"))
    if not isinstance(job, dict):
        raise ValueError("job.json does not hold an object")
    return job


def run_of(job):
    run = str(job.get("run", ""))
    return run if re.fullmatch(r"[0-9]{1,20}", run) else ""


def check_job(job):
    """Raise ValueError when a field the agent uses is missing or strange."""
    if job.get("v") != 1:
        raise ValueError(f"job.json has version {job.get('v')!r}, this agent knows version 1")
    if not run_of(job):
        raise ValueError("job.json: bad run")
    for key, pattern in (("sample_file", r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}"), ("sha256", r"[0-9a-fA-F]{64}"),
                         ("test_folder", r"[A-Za-z]:\\[^\"'<>|?*%/\x00-\x1f]{1,200}"), ("sample_name", r"(?s).{1,1000}")):
        if not isinstance(job.get(key), str) or not re.fullmatch(pattern, job[key]):
            raise ValueError(f"job.json: bad {key}")
    for key in ("as_admin", "test_outside"):
        if not isinstance(job.get(key, False), bool):
            raise ValueError(f"job.json: bad {key}")


def read_sample(drive, job, **options):
    content = read_file(Path(drive) / job["sample_file"], MAX_SAMPLE, **options)
    if hashlib.sha256(content).hexdigest() != job["sha256"].lower():
        raise ValueError("the sample on the disc does not match its SHA-256")
    return content
