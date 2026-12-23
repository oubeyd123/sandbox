"""Pretends to be the VM's agent, so the host can be built and tested without the VM.

    .venv\\Scripts\\python simulate_vm.py                 sends to the real agent API
    .venv\\Scripts\\python simulate_vm.py --port 18000    sends to a test backend

If the host hands it a task (analyze.py --no-vm), it plays one of these scenarios:
    ransom   the sample (PID 100) starts PID 110, which renames 30 test files and adds a Run key
    benign   a PyInstaller-style sample: unpacks into _MEI, writes one report file, ends
    audit    the teacher's case: PID 100 → 110 do little; PID 900, outside their tree, renames 30 files
    slow     the sample keeps running past the time limit

Sends the same kinds of events as the real agent: running processes, CPU/RAM every second,
and now and then the test sample's actions from the blueprint. Ctrl+C stops it.
"""

import argparse
import math
import random
import time
from datetime import datetime, timezone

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
    elif scenario == "benign":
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


def run_task(session, url, analysis_id, task, scenario):
    reply = session.get(f"{url}/agent/tasks/{analysis_id}/sample", timeout=10)
    reply.raise_for_status()
    sample_image = rf"C:\Users\Public\Samples\{task['sample_name']}"
    print(f"Task: {task['sample_name']} ({len(reply.content)} bytes), scenario {scenario}", flush=True)
    pending = [event("process_start", pid, image, ppid, snapshot=True, command_line=image)
               for pid, ppid, image in BASE + [(900, 820, r"C:\Windows\System32\other.exe")]]
    pending += [event("baseline_file", path=f"{task['test_folder']}\\doc{i:02}.txt", size=100, sha256="ab" * 32)
                for i in range(FOLDER_FILES)]
    steps = task_events(scenario, task, sample_image)
    started = time.monotonic()
    while True:
        elapsed = time.monotonic() - started
        while steps and steps[0][0] <= elapsed:
            pending += steps.pop(0)[1]
        pending.append(event("metrics", cpu=round(20 + random.random() * 10, 1), ram=55.0,
                             ram_used_mb=2300, ram_total_mb=4096))
        reply = session.post(f"{url}/agent/tasks/{analysis_id}/events", json={"events": pending}, timeout=5)
        if reply.status_code == 404:
            print("The host ended the task", flush=True)
            return
        reply.raise_for_status()
        pending = []
        time.sleep(1)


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
    parser.add_argument("--scenario", choices=["ransom", "benign", "audit", "slow"], default="ransom",
                        help="what to do if the host hands over a task")
    args = parser.parse_args()
    token = config.AGENT_TOKEN_FILE.read_text(encoding="ascii").strip()
    try:
        run(f"http://{args.host}:{args.port}", token, args.seconds, args.scenario)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
