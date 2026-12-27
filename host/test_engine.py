"""Runs that do not go to plan: stops, limits, crashes, the queue. A fake VM, no real one."""

import time
import unittest
from unittest import mock

import config
import main
import orchestrator
import power
import scanner as scanner_module
import vm
import vm_kvm
import vms
from db import Database
from test_scan import ScanCase, ev

RUN = r"HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run\x"
START = [ev("sample_start", 100, workdir=r"C:\TestData"), ev("process_start", 100, guid="{100}")]
END = ev("process_end", 100, guid="{100}")


class FakeVM:
    LABEL = "KVM"
    VMError = vm.VMError

    def __init__(self):
        self.calls, self.on, self.problems = [], False, []
        self.reset_fails, self.RUN_LIMIT = False, 420

    def unavailable(self):
        return None

    def details(self):
        return {"state": "running" if self.on else "poweroff", "current_snapshot": config.SNAPSHOT}

    def readiness(self, snapshot):
        return {"ready": not self.problems, "state": "poweroff", "problems": self.problems}

    def is_off(self):
        return not self.on

    def power_off(self):
        self.calls.append("off")
        self.on = False

    def restore(self, snapshot):
        if self.reset_fails:
            raise vm.VMError("disk is full")
        self.calls.append("restore")
        self.on = False

    def start(self, headless):
        self.calls.append("start")
        self.on = True


class EngineCase(ScanCase):
    use_vm = True

    def setUp(self):
        self.fake_vm = FakeVM()
        for patch in (mock.patch.dict(vms.ALL, {"kvm": self.fake_vm}),
                      mock.patch.object(orchestrator, "STOP_SECONDS", 1),
                      mock.patch.object(orchestrator, "VM_CHECK_SECONDS", 0),
                      mock.patch.object(power.SleepGuard, "start", return_value=None)):
            patch.start()
            self.addCleanup(patch.stop)
        super().setUp()

    def send(self, analysis_id, *events):
        return self.agent.post(f"/agent/tasks/{analysis_id}/events", json={"events": list(events)})

    def run_sample(self, *events, **options):
        """Upload, take the task and start the sample. Returns the analysis id."""
        analysis_id = self.upload(**options).json()["id"]
        self.take_task(analysis_id)
        self.send(analysis_id, *START, *events)
        self.started(analysis_id)
        return analysis_id

    def started(self, analysis_id):
        self.wait(analysis_id, lambda p: any(s["step"] == "sample_started" for s in p["steps"]))

    def post(self, path):
        return self.dash.post(path)

    def result(self, analysis_id):
        self.wait(analysis_id)
        report = self.dash.get(f"/api/analyses/{analysis_id}/report").json()
        self.assertEqual(self.db.get_analysis(analysis_id)["verdict"], report["verdict"])
        return report["verdict"], report["run"]["end_reason"], report


class CutShortTest(EngineCase):
    def test_time_limit_is_never_clean(self):
        verdict, reason, report = self.result(self.run_sample(timeout=5))
        self.assertEqual((verdict, reason), ("inconclusive", "timeout"))
        self.assertIn("INCOMPLETE", " ".join(report["reasons"]))

    def test_time_limit_keeps_what_was_found(self):
        analysis_id = self.run_sample(ev("process_start", 110, r"C:\Windows\System32\vssadmin.exe", 100, guid="{110}",
                                         parent_guid="{100}", command_line="vssadmin delete shadows /all"), timeout=5)
        self.assertEqual(self.result(analysis_id)[:2], ("malicious", "timeout"))

    def test_stop_and_report(self):
        analysis_id = self.run_sample()
        self.assertEqual(self.post(f"/api/analyses/{analysis_id}/stop").status_code, 204)
        time.sleep(1.3)  # the stop has been noticed; these events were still on their way
        self.send(analysis_id, ev("reg_value", 100, action="SetValue", key=RUN, value="x"))
        verdict, reason, report = self.result(analysis_id)
        self.assertEqual((verdict, reason, report["analysis"]["status"]), ("inconclusive", "stopped", "ended"))
        self.assertEqual(report["findings"], [])  # it came after the stop
        self.assertEqual(self.db.get_detections(analysis_id), [])
        self.assertIn("1 event(s) arrived after that", " ".join(report["reasons"]))
        self.assertIn("stopped by the user", self.dash.get(f"/api/analyses/{analysis_id}/report.md").text)

    def test_force_off_cuts_the_power_at_once(self):
        analysis_id = self.run_sample()
        self.fake_vm.calls.clear()
        self.assertEqual(self.post(f"/api/analyses/{analysis_id}/force-off").status_code, 204)
        self.assertEqual(self.fake_vm.calls[0], "off")  # before the answer, not at the next check
        self.assertEqual(self.result(analysis_id)[:2], ("inconclusive", "stopped"))
        self.assertIn("restore", self.fake_vm.calls)
        self.assertEqual(self.post(f"/api/analyses/{analysis_id}/force-off").status_code, 409)

    def test_force_off_while_windows_starts(self):
        analysis_id = self.upload().json()["id"]
        self.wait(analysis_id, lambda p: any(s["step"] == "vm_started" for s in p["steps"]))
        self.post(f"/api/analyses/{analysis_id}/force-off")
        self.assertEqual(self.result(analysis_id)[:2], ("inconclusive", "stopped"))

    def test_hung_vm_is_switched_off_at_the_limit_for_the_whole_run(self):
        self.assertEqual(self.upload(timeout=301).status_code, 400)  # no room left for Windows to start
        self.fake_vm.RUN_LIMIT = 3
        with mock.patch.object(vms, "max_timeout", return_value=3600):
            analysis_id = self.run_sample(timeout=60)
        verdict, reason, _ = self.result(analysis_id)
        self.assertEqual((verdict, reason), ("inconclusive", "run_limit"))
        self.assertIn("run_limit_power_off", [s["step"] for s in self.db.get_steps(analysis_id)])

    def test_vm_that_switches_itself_off(self):
        analysis_id = self.run_sample()
        self.fake_vm.on = False
        self.assertEqual(self.result(analysis_id)[:2], ("inconclusive", "vm_stopped"))

    def test_pc_that_slept(self):
        analysis_id = self.run_sample()
        with mock.patch.object(power.SleepGuard, "slept", return_value=90):
            verdict, reason, report = self.result(analysis_id)
        self.assertEqual((verdict, reason), ("inconclusive", "host_error"))
        self.assertIn("slept for 90 s", " ".join(report["story"]["limits"]))

    def test_lost_events_are_never_clean(self):
        analysis_id = self.run_sample(ev("sensor_status", what="events_lost"), END)
        self.assertEqual(self.result(analysis_id)[:2], ("inconclusive", "finished"))

    def test_program_that_windows_could_not_start_is_never_clean(self):
        # Seen on the real VM: exit code 0xC0000142, no line of the program had run.
        analysis_id = self.run_sample({**ev("sample_exit", 100, exit_code=-1073741502)}, END)
        verdict, _, report = self.result(analysis_id)
        self.assertEqual(verdict, "inconclusive")
        self.assertIn("could not start the program (0xC0000142", " ".join(report["story"]["limits"]))

    def test_undisturbed_run_is_still_clean(self):
        self.assertEqual(self.result(self.run_sample(END))[:2], ("clean", "finished"))


class RefusalTest(EngineCase):
    def test_vm_that_is_not_isolated_is_not_started(self):
        self.fake_vm.problems = ["The VM is connected to the internet."]
        verdict, reason, report = self.result(self.upload().json()["id"])
        self.assertEqual((verdict, reason), ("inconclusive", "failed"))
        self.assertIn("connected to the internet", report["analysis"]["error"])
        self.assertEqual(self.fake_vm.calls, [])

    def test_failed_reset_blocks_the_next_scan_until_it_works(self):
        analysis_id = self.run_sample()
        self.fake_vm.reset_fails = True
        self.send(analysis_id, END)
        self.wait(analysis_id)
        self.assertIn("disk is full", self.dash.get("/api/scanner").json()["blocked"])
        self.assertEqual(self.upload().status_code, 409)
        self.assertIn("disk is full", self.post("/api/scanner/recheck").json()["blocked"])
        self.fake_vm.reset_fails = False
        self.assertIsNone(self.post("/api/scanner/recheck").json()["blocked"])
        self.assertEqual(self.upload().status_code, 201)


class QueueTest(EngineCase):
    def add(self, name):
        return self.dash.post("/api/scans", params={"name": name, "timeout": 30, "queue": True},
                              content=b"MZ" + name.encode() * 40).json()["id"]

    def test_five_samples_one_after_the_other(self):
        ids = [self.add(f"s{i}.exe") for i in range(5)]
        self.assertEqual([q["id"] for q in self.dash.get("/api/scanner").json()["queue"]], ids[1:])
        for analysis_id in ids:
            self.take_task(analysis_id)
            self.send(analysis_id, *START, END)
            self.assertEqual(self.result(analysis_id)[0], "clean")
        self.assertEqual(self.fake_vm.calls, ["restore", "start", "restore"] * 5)

    def test_waiting_scan_can_be_taken_out(self):
        first, second = self.add("a.exe"), self.add("b.exe")
        self.assertEqual(self.post(f"/api/analyses/{second}/stop").status_code, 204)
        self.assertEqual(self.dash.get("/api/scanner").json()["queue"], [])
        self.assertEqual(self.db.get_analysis(second)["verdict"], "inconclusive")
        self.post(f"/api/analyses/{first}/stop")
        self.wait(first)

    def test_force_off_holds_the_queue(self):
        first, second = self.add("a.exe"), self.add("b.exe")
        self.post(f"/api/analyses/{first}/force-off")
        self.wait(first)
        self.assertEqual(self.db.get_analysis(second)["status"], "queued")
        self.assertTrue(self.dash.get("/api/scanner").json()["paused"])
        self.post("/api/queue/resume")
        self.take_task(second)
        self.post(f"/api/analyses/{second}/stop")
        self.wait(second)

    def test_queue_survives_a_restart_and_waits_for_the_user(self):
        self.db.create_analysis("a.exe", "00", 1, 30, r"C:\TestData", "x", status="queued", vm="kvm")
        again = scanner_module.Scanner(self.scanner.orchestrator)
        self.assertTrue(again.paused)
        self.assertEqual(self.fake_vm.calls, [])


class CrashTest(unittest.TestCase):
    def test_interrupted_scan_is_recorded_and_its_vm_reset(self):
        db, fake = Database(":memory:"), FakeVM()
        for verdict, name in (("clean", "a"), ("malicious", "b")):
            row = db.create_analysis(name, "00", 1, 30, r"C:\TestData", "x", status="running", vm="kvm")
            db.set_verdict(row["id"], verdict)
        with mock.patch.dict(vms.ALL, {"kvm": fake}), mock.patch.object(FakeVM, "restore", side_effect=vm.VMError("no")):
            self.assertIn("no", main.clean_up(db.fail_unfinished("Interrupted")))
        self.assertEqual([(a["verdict"], a["end_reason"]) for a in db.list_analyses()],
                         [("malicious", "host_error"), ("inconclusive", "host_error")])

    def test_virtualbox_is_left_alone(self):
        self.assertIsNone(main.clean_up([{"vm": "virtualbox"}, {"vm": None}]))


class SleepGuardTest(unittest.TestCase):
    def test_notices_sleep(self):
        guard = power.SleepGuard()
        with mock.patch.object(power, "_asleep_so_far", side_effect=[100.0, 100.5, 160.0]), \
                mock.patch.object(power.shutil, "which", return_value=None):
            guard.start()
            self.assertEqual((guard.slept(), guard.slept()), (0, 60))

    def test_the_lock_ends_with_the_scan(self):
        guard = power.SleepGuard()
        guard._lock = power.subprocess.Popen(["cat"], stdin=power.subprocess.PIPE)
        lock = guard._lock
        guard.stop()
        self.assertEqual(lock.returncode, 0)


class KvmLimitTest(unittest.TestCase):
    def test_limits(self):
        self.assertEqual((vm_kvm.RUN_LIMIT, vms.max_timeout(vm_kvm), vms.max_timeout(vm)), (420, 300, 3600))


if __name__ == "__main__":
    unittest.main()
