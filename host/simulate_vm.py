"""Pretends to be the VM's agent, so the host can be built and tested without the VM.

    .venv\\Scripts\\python simulate_vm.py                 sends to the real agent API
    .venv\\Scripts\\python simulate_vm.py --port 18000    sends to a test backend

If the host hands it a task (analyze.py --no-vm), it plays one of these scenarios:
    ransom   the sample (PID 100) starts PID 110, which renames 30 test files and adds a Run key
    benign   a PyInstaller-style sample: unpacks into _MEI, writes one report file, ends
    audit    the teacher's case: PID 100 → 110 do little; PID 900, outside their tree, renames 30 files
    slow     the sample keeps running past the time limit
    loss     like benign, but some lines never arrive (only with --socket)

--socket PATH plays the scenario into the Unix socket of a serial run instead, as a KVM VM would:
    analyze.py sample.exe --no-vm --serial       prints the path

Sends the same kinds of events as the real agent: running processes, CPU/RAM every second,
and now and then the test sample's actions from the blueprint. Ctrl+C stops it.
"""

import argparse
import json
import math
import random
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

import config

BASE = [  # pid, parent pid, image
    (4, 0, "System"), (612, 4, r"C:\Windows\System32\smss.exe"),
    (700, 612, r"C:\Windows\System32\wininit.exe"), (820, 700, r"C:\Windows\System32\services.exe"),
    (1310, 820, r"C:\Windows\System32\svchost.exe"), (1420, 820, r"C:\Windows\System32\svchost.exe"),
    (2236, 820, r"C:\Program Files\Sysmon64.exe"), (3120, 3000, r"C:\Windows\explorer.exe"),
    (4410, 3120, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
    (5012, 1420, r"C:\Program Files\Python312\pythonw.exe"),
]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event(kind, pid=None, image=None, ppid=None, **data):
    return {"kind": kind, "ts": now(), "pid": pid, "ppid": ppid, "image": image, "data": data}


class Sample:
    """The blueprint's harmless test sample, one action per call."""

    def __init__(self, pid):
        self.pid, self.image = pid, r"C:\Users\test\Desktop\fake_sample.exe"
        self.guid = f"{{sample-{pid}}}"
        self.steps = iter(self._steps())

    def _steps(self):
        yield [event("process_start", self.pid, self.image, 3120, guid=self.guid,
                     command_line=f'"{self.image}"', user="LAB\\test")]
        cmd = self.pid + 1
        yield [event("process_start", cmd, r"C:\Windows\System32\cmd.exe", self.pid,
                     guid=f"{{cmd-{cmd}}}", parent_guid=self.guid, command_line="cmd.exe /c whoami"),
               event("process_end", cmd, r"C:\Windows\System32\cmd.exe", guid=f"{{cmd-{cmd}}}")]
        yield [event("file_create", self.pid, self.image,
                     path=r"C:\Users\test\AppData\Local\Temp\sandbox_test.bat")]
        yield [event("reg_value", self.pid, self.image, action="SetValue",
                     key=r"HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run\SandboxTest",
                     value=self.image)]
        yield [event("dns_query", self.pid, self.image, query="test.sandbox.invalid",
                     status="9003", results="")]
        yield [event("net_connect", self.pid, self.image, protocol="tcp", initiated=True,
                     dst_ip="203.0.113.10", dst_port=443)]
        yield [event("process_end", self.pid, self.image, guid=self.guid)]

    def next(self):
        return next(self.steps, None)


FOLDER_FILES = 20


def task_events(scenario, task, sample_image):
    """The scenario as a list of (seconds after the start, [events])."""
    folder = task["test_folder"]
    docs = [f"{folder}\\doc{i:02}.txt" for i in range(FOLDER_FILES)]
    root, child = (100, "{root-100}"), (110, "{child-110}")
    steps = [(0, [event("sample_start", root[0], sample_image, workdir=folder, sha256=task["sha256"]),
                  event("process_start", root[0], sample_image, 5012, guid=root[1],
                        command_line=f'"{sample_image}"', user="LAB\\test")]),
             (1, [event("file_create", root[0], sample_image,
                        path=r"C:\Users\test\AppData\Local\Temp\_MEI4242\python312.dll"),
                  event("process_start", child[0], sample_image, root[0], guid=child[1], parent_guid=root[1],
                        command_line=f'"{sample_image}"')])]

    def renames(pid, image, files, at):
        out = []
        for path in files:
            out += [event("file_access", pid, image, path=path, access="delete", mask=0x10000),
                    event("fs_change", path=path + ".locked", old_path=path, action="renamed")]
        return [(at, out)]

    def end(at, code=0):
        return [(at, [event("process_end", child[0], sample_image, guid=child[1])]),
                (at + 1, [event("process_end", root[0], sample_image, guid=root[1]),
                          event("sample_exit", root[0], sample_image, exit_code=code)])]

    if scenario == "ransom":
        steps += renames(child[0], sample_image, docs[:15], 3) + renames(child[0], sample_image, docs[15:], 4)
        steps += [(5, [event("reg_value", child[0], sample_image, action="SetValue",
                             key=r"HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
                             value=sample_image),
                       event("file_create", child[0], sample_image, path=f"{folder}\\HOW_TO_DECRYPT.txt"),
                       event("fs_change", path=f"{folder}\\HOW_TO_DECRYPT.txt", action="added")])]
        steps += [(6, [event("dns_query", child[0], sample_image, query="update.example.invalid", status="9003", results=""),
                       event("net_connect", child[0], sample_image, protocol="tcp", initiated=True,
                             dst_ip="203.0.113.10", dst_port=443),
                       event("dns_query", 1310, BASE[4][2], query="time.example.com", status="0", results="192.0.2.1")])]
        steps += end(7)
    elif scenario in ("benign", "loss"):
        steps += [(3, [event("file_access", child[0], sample_image, path=f"{folder}\\report.csv", access="write", mask=2),
                       event("file_create", child[0], sample_image, path=f"{folder}\\report.csv"),
                       event("fs_change", path=f"{folder}\\report.csv", action="added")])]
        steps += end(5)
    elif scenario == "audit":
        steps += renames(900, r"C:\Windows\System32\other.exe", docs[:30] + [d + "b" for d in docs[:10]], 3)
        steps += end(5)
    elif scenario == "slow":
        steps += [(3, [event("fs_change", path=docs[0], action="modified"),
                       event("file_access", child[0], sample_image, path=docs[0], access="write", mask=2)])]
    return steps


def first_events(test_folder):
    """What the agent sends before the sample runs: the processes and the test folder."""
    events = [event("process_start", pid, image, ppid, snapshot=True, command_line=image)
              for pid, ppid, image in BASE + [(900, 820, r"C:\Windows\System32\other.exe")]]
    return events + [event("baseline_file", path=f"{test_folder}\\doc{i:02}.txt", size=100, sha256="ab" * 32)
                     for i in range(FOLDER_FILES)]


def heartbeat():
    return event("metrics", cpu=round(20 + random.random() * 10, 1), ram=55.0, ram_used_mb=2300, ram_total_mb=4096)


def play(scenario, task, sample_image, send):
    """Send the scenario in real time, one batch a second, until send() returns False."""
    pending, steps, started = first_events(task["test_folder"]), task_events(scenario, task, sample_image), time.monotonic()
    while True:
        while steps and steps[0][0] <= time.monotonic() - started:
            pending += steps.pop(0)[1]
        if not send(pending + [heartbeat()]):
            print("The host ended the task", flush=True)
            return
        pending = []
        time.sleep(1)


def run_task(session, url, analysis_id, task, scenario):
    reply = session.get(f"{url}/agent/tasks/{analysis_id}/sample", timeout=10)
    reply.raise_for_status()
    print(f"Task: {task['sample_name']} ({len(reply.content)} bytes), scenario {scenario}", flush=True)

    def send(events):
        reply = session.post(f"{url}/agent/tasks/{analysis_id}/events", json={"events": events}, timeout=5)
        if reply.status_code == 404:
            return False
        reply.raise_for_status()
        return True

    play(scenario, task, rf"C:\Users\Public\Samples\{task['sample_name']}", send)


def run_socket(path, scenario, run_id=None, wait=30):
    """Be the serial port of a KVM VM: a hello, then numbered lines, until the host hangs up."""
    path = Path(path)
    deadline = time.monotonic() + wait
    while True:
        link = socket.socket(socket.AF_UNIX)
        try:
            link.connect(str(path))
            break
        except (FileNotFoundError, ConnectionRefusedError):
            link.close()
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)
    number = 0

    def line(**item):
        nonlocal number
        text = json.dumps({"n": number, **item}) + "\n"
        number += 1
        return text.encode()

    def send(events):
        nonlocal number
        out = b""
        for item in events:
            if scenario == "loss" and item["kind"] == "file_create":
                number += 1  # this one got lost on the way
                continue
            out += line(type="event", event=item)
        try:
            link.sendall(out)
        except (BrokenPipeError, ConnectionResetError):
            return False
        return True

    with link:
        link.sendall(line(type="hello", v=1, run=run_id or path.parent.name, computer="SIMULATED-VM", windows="10.0.19045"))
        print(f"Connected to {path}, scenario {scenario}", flush=True)
        task = {"test_folder": config.TEST_FOLDER, "sha256": "00" * 32}
        play(scenario, task, r"C:\Users\Public\Samples\sample.exe", send)


def run(url, token, seconds, scenario="ransom"):
    session = requests.Session()
    session.headers["X-Agent-Token"] = token
    reply = session.post(f"{url}/agent/hello", json={"computer": "SIMULATED-VM"}, timeout=5)
    reply.raise_for_status()
    analysis_id = reply.json()["analysis_id"]
    session.headers["X-Session-Token"] = reply.json().get("session", "")
    print(f"Session {analysis_id} started", flush=True)
    if reply.json().get("task"):
        return run_task(session, url, analysis_id, reply.json()["task"], scenario)
    pending = [event("process_start", pid, image, ppid, snapshot=True, command_line=image)
               for pid, ppid, image in BASE]
    sample, next_pid, started = None, 6000, time.monotonic()
    tick = 0
    while seconds is None or time.monotonic() - started < seconds:
        tick += 1
        pending.append(event("metrics", cpu=round(20 + 15 * math.sin(tick / 8) + random.random() * 10, 1),
                             ram=round(55 + 5 * math.sin(tick / 30), 1), ram_used_mb=2300, ram_total_mb=4096))
        if tick % 4 == 0:
            pending.append(event("reg_value", 1310, BASE[4][2], action="SetValue",
                                 key=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telemetry\Last",
                                 value=f"DWORD (0x{tick:08x})"))
        if tick % 15 == 3:
            sample, next_pid = Sample(next_pid), next_pid + 10
        if sample:
            step = sample.next()
            pending += step or []
            sample = sample if step else None
        reply = session.post(f"{url}/agent/tasks/{analysis_id}/events", json={"events": pending}, timeout=5)
        reply.raise_for_status()
        pending = []
        time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description="Simulated VM agent")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=config.AGENT_API_PORT)
    parser.add_argument("--seconds", type=float, help="stop after this long (default: never)")
    parser.add_argument("--scenario", choices=["ransom", "benign", "audit", "slow", "loss"], default="ransom",
                        help="what to do if the host hands over a task")
    parser.add_argument("--socket", help="play into this Unix socket (a serial run) instead of the agent API")
    parser.add_argument("--run", help="run id for the hello (default: the name of the socket's folder)")
    args = parser.parse_args()
    if args.socket:
        try:
            return run_socket(args.socket, args.scenario, args.run)
        except KeyboardInterrupt:
            return
    if args.scenario == "loss":
        parser.error("the loss scenario needs --socket")
    token = config.AGENT_TOKEN_FILE.read_text(encoding="ascii").strip()
    try:
        run(f"http://{args.host}:{args.port}", token, args.seconds, args.scenario)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
