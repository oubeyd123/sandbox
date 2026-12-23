"""Guest agent: tells the host the VM is up, then streams Sysmon events and CPU/RAM.

If the host answers the hello with a task, the agent also downloads the sample, records the
test folder as it was, watches it, and runs the sample.

Started at logon by the scheduled task that install-agent.ps1 creates.
Reads config.json and writes agent.log, both in its own folder.
If the host restarts or goes away, it says hello again and starts a new session.
"""

import hashlib
import json
import logging
import os
import platform
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil
import requests

import collector
import sysmon

FOLDER = Path(__file__).resolve().parent
RETRY_SECONDS = 2
BATCH = 500  # events per POST, well under the host's 1 MB limit
MAX_PENDING = 20_000  # while the host is unreachable; the oldest are dropped first
READ_SECONDS = 2  # reading one log per round, so a flood of events never stops the sending
SAMPLES = r"C:\Users\Public\Downloads"  # where the agent saves the sample; a usual place to run things from
SYSMON_SERVICE = "Sysmon64"  # replaced by config.json's sysmon_service (prepare-snapshot renames Sysmon)


class SessionGone(Exception):
    """The host no longer accepts events for this session."""


def utc_now(timestamp=None):
    moment = datetime.fromtimestamp(timestamp, timezone.utc) if timestamp else datetime.now(timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def say_hello(session, host_url):
    """Return (analysis id, task or None), or (None, None) if the host did not accept.

    Also sets the session's own token, which every later request of this session needs.
    """
    body = {"computer": platform.node(), "windows": platform.version()}
    try:
        reply = session.post(f"{host_url}/agent/hello", json=body, timeout=5)
        reply.raise_for_status()
        answer = reply.json()
        analysis_id, task = int(answer["analysis_id"]), answer.get("task")
        session.headers["X-Session-Token"] = str(answer.get("session") or "")
    except (requests.RequestException, ValueError, KeyError, TypeError) as error:
        logging.warning("No hello yet: %s", error)
        return None, None
    logging.info("Host accepted the hello, session %s%s", analysis_id, " with a task" if task else "")
    return analysis_id, task


def prepare_task(session, host_url, analysis_id, task):
    """Prepare the test folder and download the sample. Returns (events, watcher, sample path)."""
    folder = task["test_folder"]
    if "'" in folder or "\"" in folder:
        raise ValueError("bad test folder")
    collector.prepare_folder(folder)
    events = collector.baseline(folder)
    watcher = collector.FolderWatcher(folder)
    watcher.start()
    reply = session.get(f"{host_url}/agent/tasks/{analysis_id}/sample", timeout=60)
    reply.raise_for_status()
    if hashlib.sha256(reply.content).hexdigest() != task["sha256"]:
        raise ValueError("the downloaded sample does not match its SHA-256")
    path = collector.save_sample(reply.content, task["sample_name"], SAMPLES)
    return events, watcher, path


def launch_sample(path, task):
    """Start the sample. Returns (its start event, process)."""
    as_admin = bool(task.get("as_admin"))
    process = collector.launch(path, task["test_folder"], as_admin)
    rights = "administrator" if as_admin else "normal user"
    logging.info("Sample started as %s: %s, PID %s", rights, path, process.pid)
    return collector.event("sample_start", process.pid, str(path), sha256=task["sha256"],
                           workdir=task["test_folder"], user=os.environ.get("USERNAME"), rights=rights), process


def running_processes():
    """Every running process, so the dashboard's tree starts complete."""
    events = []
    for process in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "create_time"]):
        info = process.info
        events.append({
            "kind": "process_start", "ts": utc_now(info["create_time"]) if info["create_time"] else "",
            "pid": info["pid"], "ppid": info["ppid"], "image": info["exe"] or info["name"],
            "data": {"snapshot": True, "name": info["name"],
                     "command_line": " ".join(info["cmdline"] or [])[:sysmon.MAX_TEXT]},
        })
    return events


class SensorCheck:
    """Reports once each time Sysmon stops or starts running again."""

    def __init__(self, service=None):
        self.service, self.running, self.checked = service or SYSMON_SERVICE, True, time.monotonic()

    def __call__(self):
        if time.monotonic() - self.checked < 5:
            return []
        self.checked = time.monotonic()
        try:
            status = psutil.win_service_get(self.service).status()
        except Exception as error:  # psutil raises its own errors when the service is gone
            status = f"missing ({type(error).__name__})"
        running = status == "running"
        if running == self.running:
            return []
        self.running = running
        what = "sysmon_running" if running else "sysmon_stopped"
        return [collector.event("sensor_status", what=what, service=self.service, status=status)]


def metrics(behind=False):
    """CPU and RAM. behind: Windows has more events the agent has not read yet."""
    memory = psutil.virtual_memory()
    return {"kind": "metrics", "ts": utc_now(), "pid": None, "ppid": None, "image": None,
            "data": {"cpu": psutil.cpu_percent(interval=None), "ram": memory.percent,
                     "ram_used_mb": memory.used // 2**20, "ram_total_mb": memory.total // 2**20,
                     "behind": behind}}


def send(session, url, pending):
    """Send pending events in batches; remove each batch the host accepted."""
    while pending:
        reply = session.post(url, json={"events": pending[:BATCH]}, timeout=10)
        if reply.status_code == 404:
            raise SessionGone()
        if reply.status_code == 422:  # the host refused this batch; never retry it
            logging.error("Host refused a batch: %s", reply.text[:500])
        else:
            reply.raise_for_status()
        del pending[:BATCH]


def read_log(last_record, **options):
    """What is new in one log, in pages of 500, for READ_SECONDS at most.

    Returns (events, last record, behind); behind means there is more to read next round.
    """
    events, stop = [], time.monotonic() + READ_SECONDS
    while True:
        new, last_record, seen = sysmon.read_after(last_record, **options)
        events += new
        if seen < 500:
            return events, last_record, False
        if time.monotonic() > stop:
            return events, last_record, True


def stream(session, host_url, analysis_id, task=None):
    url = f"{host_url}/agent/tasks/{analysis_id}/events"
    pending = []
    sensors = SensorCheck()
    mouse = collector.Mouse()
    psutil.cpu_percent(interval=None)  # the first reading is meaningless
    failing_since = None
    watcher = process = audit = None
    path = None
    if task:
        audit = collector.audit_reader(task["test_folder"])
        try:
            pending, watcher, path = prepare_task(session, host_url, analysis_id, task)
        except Exception as error:  # reported to the host, which ends the analysis
            logging.exception("Could not start the task")
            pending.append(collector.event("sample_error", error=f"{type(error).__name__}: {error}"[:2000]))
    # Read from here on: what Windows did while the sample was being prepared is only noise.
    last_record = sysmon.newest_record_id()
    last_audit = sysmon.newest_record_id(collector.SECURITY) if audit else 0
    pending += running_processes()
    if path:
        try:
            start, process = launch_sample(path, task)
            pending.append(start)
        except Exception as error:
            logging.exception("Could not start the sample")
            pending.append(collector.event("sample_error", error=f"{type(error).__name__}: {error}"[:2000]))
    while True:
        started = time.monotonic()
        new, last_record, behind = read_log(last_record)
        pending += new
        if audit:
            new, last_audit, more = read_log(last_audit, log=collector.SECURITY, converter=audit,
                                             event_ids=[4663, 1102])
            pending += new
            behind = behind or more
        if watcher:
            pending += watcher.drain()
        pending += sensors()
        if process:
            mouse()  # many samples wait for signs of a user before doing anything
        if process and process.poll() is not None:
            pending.append(collector.event("sample_exit", process.pid, exit_code=process.returncode))
            process = None
        pending.append(metrics(behind))
        del pending[:-MAX_PENDING]
        try:
            send(session, url, pending)
            failing_since = None
        except requests.RequestException as error:
            failing_since = failing_since or time.monotonic()
            if time.monotonic() - failing_since > 30:
                logging.warning("Host unreachable for 30 s: %s", error)
                raise SessionGone() from error
        time.sleep(max(0.0, 1 - (time.monotonic() - started)))


def main():
    logging.basicConfig(
        filename=FOLDER / "agent.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    logging.info("Agent started")
    # utf-8-sig: Windows PowerShell writes a byte order mark
    global SYSMON_SERVICE
    config = json.loads((FOLDER / "config.json").read_text(encoding="utf-8-sig"))
    SYSMON_SERVICE = config.get("sysmon_service") or SYSMON_SERVICE
    session = requests.Session()
    session.trust_env = False  # ignore proxy settings, which a sample could change
    session.headers["X-Agent-Token"] = config["token"]
    while True:
        analysis_id, task = say_hello(session, config["host_url"])
        if analysis_id is None:
            time.sleep(RETRY_SECONDS)
            continue
        try:
            stream(session, config["host_url"], analysis_id, task)
        except SessionGone:
            logging.info("Session %s ended, saying hello again", analysis_id)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logging.exception("Agent stopped")  # there is no window to show it in
        raise
