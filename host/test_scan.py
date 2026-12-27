"""Tests for scans started from the dashboard, with a fake agent and no VM."""

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import agent_api
import config
import dashboard_api
import live
import orchestrator
import vm
from db import Database
from scanner import Scanner

TOKEN = "t0ken"
PAGE = {"origin": "http://127.0.0.1:8001"}
EXE = b"MZ" + b"\0" * 200
IMAGE = r"C:\Users\Public\Samples\s.exe"


def ev(kind, pid=None, image=IMAGE, ppid=None, **data):
    return {"kind": kind, "ts": "2026-12-21T10:00:00Z", "pid": pid, "ppid": ppid, "image": image, "data": data}


class ScanCase(unittest.TestCase):
    use_vm = False
    fake_vm = vm

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for patch in (mock.patch.object(config, "DATA", Path(folder.name)),
                      mock.patch.object(orchestrator, "GRACE_SECONDS", 0),
                      mock.patch.object(agent_api, "HELLO_SECONDS", 0)):
            patch.start()
            self.addCleanup(patch.stop)
        self.folder = Path(folder.name)
        self.db = Database(":memory:")
        broadcaster = live.Broadcaster()
        self.scanner = Scanner(orchestrator.Orchestrator(self.db, broadcaster, use_vm=self.use_vm, vm=self.fake_vm,
                                                         say=lambda text: None))
        self.agent = TestClient(agent_api.create_app(self.db, broadcaster, TOKEN), headers={"X-Agent-Token": TOKEN})
        self.dash = TestClient(dashboard_api.create_app(self.db, broadcaster, self.scanner),
                               base_url="http://127.0.0.1:8001", headers=PAGE)
        self.dash.__enter__()  # one event loop for all requests, so the background scan keeps running
        self.addCleanup(self.dash.__exit__, None, None, None)

    def upload(self, name="s.exe", content=EXE, timeout=30, **extra):
        return self.dash.post("/api/scans", params={"name": name, "timeout": timeout}, content=content, **extra)

    def wait(self, analysis_id, check=lambda p: p["done"], seconds=15):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            progress = self.dash.get(f"/api/analyses/{analysis_id}/progress").json()
            if check(progress):
                return progress
            time.sleep(0.05)
        self.fail(f"not reached in {seconds} s: {progress}")

    def take_task(self, analysis_id):
        self.wait(analysis_id, lambda p: p["analysis"]["status"] == "waiting")
        time.sleep(agent_api.HELLO_SECONDS)  # one hello per second (0 in these tests)
        reply = self.agent.post("/agent/hello", json={"computer": "vm"}).json()
        self.assertEqual(reply["analysis_id"], analysis_id)
        self.agent.headers["X-Session-Token"] = reply["session"]
        return reply["task"]


class ScanTest(ScanCase):
    def test_upload_to_result_and_history(self):
        analysis_id = self.upload().json()["id"]
        self.assertEqual(self.take_task(analysis_id)["timeout"], 30)
        self.assertEqual(self.agent.get(f"/agent/tasks/{analysis_id}/sample").content, EXE)
        self.agent.post(f"/agent/tasks/{analysis_id}/events", json={"events": [
            ev("sample_start", 100, workdir=r"C:\TestData"), ev("process_start", 100, guid="{100}"),
            ev("dns_query", 100, query="a.example", results=""),
            ev("dns_query", 4, "System", query="windows.example", results=""),
            ev("process_end", 100, guid="{100}")]})
        self.wait(analysis_id)
        result = self.dash.get(f"/api/analyses/{analysis_id}/report").json()
        self.assertEqual((result["verdict"], result["run"]["end_reason"]), ("clean", "finished"))
        self.assertEqual([n["target"] for n in result["network"]["sample"]], ["a.example"])
        self.assertEqual(result["network"]["others"][0]["targets"], ["windows.example"])
        self.assertIn("a.example", self.dash.get(f"/api/analyses/{analysis_id}/report.md").text)
        page = self.dash.get(f"/api/analyses/{analysis_id}/report.html")
        self.assertIn("attachment", page.headers["content-disposition"])
        self.assertIn("a.example", page.text)
        time.sleep(agent_api.HELLO_SECONDS)
        self.agent.post("/agent/hello", json={})  # a live session is not a scan
        history = self.dash.get("/api/scans").json()
        self.assertEqual([(s["id"], s["file_name"], s["verdict"]) for s in history], [(analysis_id, "s.exe", "clean")])
        self.assertEqual(list((self.folder / "uploads").iterdir()), [])
        self.assertFalse(self.scanner.busy)

    def test_waits_for_events_the_agent_has_not_read_yet(self):
        analysis_id = self.upload().json()["id"]
        self.take_task(analysis_id)
        send = lambda *events: self.agent.post(f"/agent/tasks/{analysis_id}/events", json={"events": list(events)})
        send(ev("sample_start", 100, workdir=r"C:\TestData"), ev("process_start", 100, guid="{100}"),
             ev("sample_exit", 100, exit_code=0), ev("process_end", 100, guid="{100}"),
             ev("metrics", None, None, behind=True))
        self.wait(analysis_id, lambda p: any(s["step"] == "sample_started" for s in p["steps"]))
        time.sleep(1.5)  # the main process has ended, but its child is still in the unread events
        self.assertFalse(self.dash.get(f"/api/analyses/{analysis_id}/progress").json()["done"])
        send(ev("process_start", 110, ppid=100, guid="{110}", parent_guid="{100}"),
             ev("process_end", 110, guid="{110}"), ev("metrics", None, None, behind=False))
        self.wait(analysis_id)
        result = self.dash.get(f"/api/analyses/{analysis_id}/report").json()
        self.assertEqual((result["run"]["end_reason"], result["run"]["events_missing"]), ("finished", False))
        self.assertIn("2 process(es)", " ".join(result["reasons"]))

    def test_silent_agent_makes_a_quiet_scan_inconclusive(self):
        with mock.patch.object(orchestrator, "SILENT_SECONDS", 0.5):
            analysis_id = self.upload(timeout=5).json()["id"]
            self.take_task(analysis_id)
            self.agent.post(f"/agent/tasks/{analysis_id}/events", json={"events": [
                ev("sample_start", 100, workdir=r"C:\TestData"), ev("process_start", 100, guid="{100}")]})
            self.wait(analysis_id)  # and then nothing more: the agent was killed
        result = self.dash.get(f"/api/analyses/{analysis_id}/report").json()
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("stopped reporting", " ".join(result["reasons"]))

    def test_time_limit_with_unread_events_is_said(self):
        with mock.patch.object(orchestrator, "CATCH_UP_SECONDS", 0):
            analysis_id = self.upload(timeout=5).json()["id"]
            self.take_task(analysis_id)
            self.agent.post(f"/agent/tasks/{analysis_id}/events", json={"events": [
                ev("sample_start", 100, workdir=r"C:\TestData"), ev("process_start", 100, guid="{100}"),
                ev("metrics", None, None, behind=True)]})
            self.wait(analysis_id)
        result = self.dash.get(f"/api/analyses/{analysis_id}/report").json()
        self.assertEqual(result["run"]["end_reason"], "timeout")
        self.assertIn("EVENTS MISSING", " ".join(result["reasons"]))

    def test_no_hello_while_a_scan_runs(self):
        analysis_id = self.upload().json()["id"]
        self.take_task(analysis_id)
        time.sleep(agent_api.HELLO_SECONDS)
        # The sample read the agent token and says hello: nothing for it, no new session.
        self.assertEqual(self.agent.post("/agent/hello", json={}).status_code, 409)
        self.assertEqual(len(self.dash.get("/api/analyses").json()), 1)

    def test_one_scan_at_a_time_and_stop(self):
        analysis_id = self.upload().json()["id"]
        self.assertEqual(self.upload().status_code, 409)
        self.assertEqual(self.dash.post(f"/api/analyses/{analysis_id + 1}/stop").status_code, 409)
        self.assertEqual(self.dash.post(f"/api/analyses/{analysis_id}/stop").status_code, 204)
        analysis = self.wait(analysis_id)["analysis"]
        # Stopped before anything ran: it must not be shown as harmless.
        self.assertEqual((analysis["status"], analysis["verdict"]), ("failed", "inconclusive"))
        self.assertEqual(self.upload().status_code, 201)

    def test_refused_uploads(self):
        for name, content in (("s.txt", EXE), ("s.exe", b"hello" * 50), ("s.exe", b""), ("s.exe", b"MZ")):
            self.assertEqual(self.upload(name, content).status_code, 400, (name, content))
        self.assertEqual(self.upload(timeout=1).status_code, 422)
        self.assertFalse(self.scanner.busy)
        self.assertEqual(self.dash.get("/api/scans").json(), [])

    def test_other_websites_cannot_start_or_stop_scans(self):
        for origin in ("https://evil.example", "null"):
            self.assertEqual(self.upload(headers={"origin": origin}).status_code, 403)
            self.assertEqual(self.dash.post("/api/analyses/1/stop", headers={"origin": origin}).status_code, 403)

    def test_file_name_is_cleaned(self):
        analysis_id = self.upload(name="..\\..\\a|b`<x>.exe").json()["id"]
        self.assertEqual(self.db.get_analysis(analysis_id)["file_name"], "a_b__x_.exe")


class SlowVM:
    """A VM whose restore waits until the test lets it go."""
    VMError = vm.VMError

    def __init__(self):
        self.go = threading.Event()

    def details(self):
        return {"state": "running", "current_snapshot": config.SNAPSHOT}

    def restore(self, snapshot):
        self.go.wait(10)

    def start(self, headless):
        pass


class OldAgentTest(ScanCase):
    use_vm = True

    @property
    def fake_vm(self):
        self.machine = SlowVM()
        return self.machine

    def test_agent_of_the_old_vm_cannot_take_the_task(self):
        analysis_id = self.upload().json()["id"]
        self.assertIsNone(self.agent.post("/agent/hello", json={}).json()["task"])
        self.machine.go.set()
        self.take_task(analysis_id)


class ReadinessTest(unittest.TestCase):
    def check(self, names, info=""):
        with mock.patch.object(vm, "snapshots", return_value=names), mock.patch.object(vm, "state", return_value="poweroff"), \
                mock.patch.object(vm, "_vbox", return_value=info):
            return vm.readiness("Clean")

    def test_missing_snapshot(self):
        self.assertFalse(self.check(["Other"])["ready"])

    def test_isolation_warnings(self):
        nic = "NIC 1:                       MAC: 08, Attachment: Host-only Interface 'x', Cable connected: on\n"
        safe = nic + "NIC 2:                       disabled\nClipboard Mode:              disabled\n"
        self.assertEqual(self.check(["Clean"], safe)["problems"], [])
        open_vm = nic + ("NIC 2:                       MAC: 08, Attachment: NAT, Cable connected: on\n"
                         "NIC 2 Settings:  MTU: 0\nClipboard Mode:              HostToGuest\n")
        self.assertEqual(len(self.check(["Clean"], open_vm)["problems"]), 2)
        devices = safe + 'xHCI USB:                    enabled\n  Port 1, Unit 0: UUID: 4b\n    Location: "C:\\x\\guest-setup-4.iso"\n'
        self.assertEqual(len(self.check(["Clean"], devices)["problems"]), 2)


class FailedVMTest(unittest.TestCase):
    def test_missing_snapshot_is_reported_not_raised(self):
        import asyncio

        class NoSnapshot(SlowVM):
            def restore(self, snapshot):
                raise vm.VMError("VM has no snapshot")

        with tempfile.TemporaryDirectory() as folder, mock.patch.object(config, "DATA", Path(folder)):
            sample = Path(folder) / "s.exe"
            sample.write_bytes(EXE)
            db = Database(":memory:")
            runner = orchestrator.Orchestrator(db, live.Broadcaster(), vm=NoSnapshot(), say=lambda text: None)
            analysis_id, _ = asyncio.run(runner.analyze(sample, 30, r"C:\TestData"))
            analysis = db.get_analysis(analysis_id)
            self.assertEqual((analysis["status"], analysis["verdict"]), ("failed", "inconclusive"))
            self.assertIn("no snapshot", analysis["error"])


if __name__ == "__main__":
    unittest.main()
