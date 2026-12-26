"""Tests for the detection rules. Run from this folder: python -m unittest"""

import unittest
from collections import Counter

import rules
from db import Database

EXPLORER = r"C:\Windows\explorer.exe"
SAMPLE = r"C:\Users\test\Desktop\fake_sample.exe"


class Events:
    """Builds events with increasing ids, the way the database stores them."""

    def __init__(self):
        self.next_id = 0

    def __call__(self, kind, pid, image=None, ppid=None, **data):
        self.next_id += 1
        return {"id": self.next_id, "kind": kind, "ts": "2026-12-19T10:00:00Z", "pid": pid,
                "ppid": ppid, "image": image, "data": data}

    def base(self):
        """Processes already running when the session began."""
        return [self("process_start", 4, "System", 0, snapshot=True),
                self("process_start", 820, r"C:\Windows\System32\services.exe", 4, snapshot=True),
                self("process_start", 1310, r"C:\Windows\System32\svchost.exe", 820, snapshot=True),
                self("process_start", 3120, EXPLORER, 3000, snapshot=True)]

    def sample(self, pid=6000):
        return self("process_start", pid, SAMPLE, 3120, guid="{s}", command_line=SAMPLE)


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.ev = Events()
        self.engine = rules.Engine()
        self.engine.feed(self.ev.base())

    def matched(self, *events):
        self.engine.feed(list(events))
        return set(self.engine.matches)

    def test_blueprint_test_sample_is_malicious(self):
        ev = self.ev
        found = self.matched(
            ev.sample(),
            ev("process_start", 6001, r"C:\Windows\System32\cmd.exe", 6000, guid="{c}",
               parent_guid="{s}", command_line="cmd.exe /c whoami"),
            ev("file_create", 6000, SAMPLE, path=r"C:\Users\test\AppData\Local\Temp\sandbox_test.bat"),
            ev("reg_value", 6000, SAMPLE, action="SetValue",
               key=r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\SandboxTest", value=SAMPLE),
            ev("dns_query", 6000, SAMPLE, query="test.sandbox.invalid"),
            ev("net_connect", 6000, SAMPLE, initiated=True, dst_ip="203.0.113.10", dst_port=443))
        self.assertEqual(found, {"shell", "exe_dropped", "run_key", "network"})
        self.assertEqual(self.engine.verdict(), "malicious")
        self.assertEqual(self.engine.matches["run_key"], [8])  # the reg_value event's id

    def test_windows_background_activity_is_ignored(self):
        ev = self.ev
        found = self.matched(
            ev("reg_value", 1310, "svchost.exe", action="SetValue",
               key=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater"),
            ev("process_start", 7000, r"C:\Windows\System32\cmd.exe", 1310, command_line="cmd /c x"),
            ev("process_start", 7001, r"C:\Windows\System32\vssadmin.exe", 7000,
               command_line="vssadmin delete shadows /all"))
        self.assertEqual(found, set())
        self.assertEqual(self.engine.verdict(), "clean")

    def test_a_console_the_user_opens_is_not_a_finding_but_what_it_runs_is_checked(self):
        ev = self.ev
        found = self.matched(
            ev("process_start", 6100, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 3120,
               guid="{p}"),
            ev("process_start", 6101, SAMPLE, 6100, guid="{s}", parent_guid="{p}"),
            ev("process_start", 6102, r"C:\Windows\System32\cmd.exe", 6101, guid="{c}", parent_guid="{s}"))
        self.assertEqual(found, {"shell"})
        self.assertEqual(self.engine.matches["shell"], [7])

    def test_high_rules(self):
        ev = self.ev
        found = self.matched(
            ev.sample(),
            ev("process_start", 6001, r"C:\Windows\System32\schtasks.exe", 6000,
               command_line="schtasks /Create /SC ONLOGON /TN x /TR c:\\x.exe"),
            ev("process_start", 6002, r"C:\Windows\System32\vssadmin.exe", 6000,
               command_line="vssadmin.exe Delete Shadows /All /Quiet"),
            ev("reg_value", 6000, SAMPLE, action="SetValue",
               key=r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware"),
            ev("remote_thread", 6000, SAMPLE, target_pid=3120, target_image=EXPLORER))
        self.assertEqual(found, {"scheduled_task", "shadow_delete", "defender", "injection"})

    def test_command_line_patterns(self):
        for command, rule in [
            ("powershell Set-MpPreference -DisableRealtimeMonitoring $true", "defender"),
            ("powershell Add-MpPreference -ExclusionPath C:\\", "defender"),
            ("wmic shadowcopy delete", "shadow_delete"),
            ("powershell Get-WmiObject Win32_ShadowCopy | Remove-WmiObject", "shadow_delete"),
            ("powershell Register-ScheduledTask -TaskName x", "scheduled_task"),
        ]:
            with self.subTest(command=command):
                engine = rules.Engine()
                ev = Events()
                engine.feed(ev.base() + [ev.sample(), ev("process_start", 6001, "x.exe", 6000,
                                                         parent_guid="{s}", command_line=command)])
                self.assertIn(rule, engine.matches)

    def test_only_internet_connections_count(self):
        ev = self.ev
        self.matched(ev.sample(),
                     *(ev("net_connect", 6000, SAMPLE, initiated=True, dst_ip=ip)
                       for ip in ("192.168.56.1", "10.0.0.5", "127.0.0.1", "fe80::1", "239.255.255.250",
                                  "not an ip")))
        self.assertNotIn("network", self.engine.matches)
        self.matched(ev("net_connect", 6000, SAMPLE, initiated=True, dst_ip="8.8.8.8"))
        self.assertIn("network", self.engine.matches)

    def test_dropped_files_must_be_programs_in_appdata_or_temp(self):
        ev = self.ev
        self.matched(ev.sample(),
                     ev("file_create", 6000, SAMPLE, path=r"C:\Users\test\AppData\Roaming\notes.txt"),
                     ev("file_create", 6000, SAMPLE, path=r"C:\Users\test\Desktop\tool.exe"))
        self.assertNotIn("exe_dropped", self.engine.matches)
        self.matched(ev("file_create", 6000, SAMPLE, path=r"C:\Users\test\AppData\Roaming\x\up.DLL"))
        self.assertIn("exe_dropped", self.engine.matches)

    def test_events_from_a_reused_pid_belong_to_the_new_process(self):
        ev = self.ev
        self.matched(ev.sample(pid=1310))  # same pid as a background svchost had
        self.matched(ev("dns_query", 1310, SAMPLE, query="evil.example"))
        self.assertIn("network", self.engine.matches)

    def test_parent_loops_do_not_hang(self):
        ev = self.ev
        self.matched(ev("process_start", 9000, "a.exe", 9001, guid="{a}", parent_guid="{b}"),
                     ev("process_start", 9001, "b.exe", 9000, guid="{b}", parent_guid="{a}"),
                     ev("process_start", 9001, "b.exe", 9001, guid="{c}", parent_guid="{c}"))
        self.assertEqual(self.engine.matches, {})

    def test_evidence_is_capped(self):
        ev = self.ev
        self.matched(ev.sample(), *(ev("dns_query", 6000, SAMPLE, query=f"{i}.example") for i in range(80)))
        self.assertEqual(len(self.engine.matches["network"]), rules.MAX_EVIDENCE)


FOLDER = r"C:\TestData"


class SampleRun:
    """A task-mode trace: the agent starts the sample (PID 100), which starts PID 110.
    PID 900 is a process outside their tree. Files live in the test folder."""

    def __init__(self, files=20):
        self.ev = Events()
        self.engine = rules.Engine(sample_mode=True)
        ev = self.ev
        self.engine.feed(ev.base() + [
            ev("process_start", 5000, r"C:\Program Files\Python312\pythonw.exe", 3120, snapshot=True),
            ev("process_start", 900, r"C:\Windows\System32\other.exe", 820, snapshot=True),
        ] + [ev("baseline_file", None, path=f"{FOLDER}\\doc{i}.txt", size=10, sha256="0" * 64)
             for i in range(files)])

    def start_sample(self):
        ev = self.ev
        self.engine.feed([
            ev("sample_start", 100, r"C:\Users\Public\Samples\s.exe", workdir=FOLDER),
            ev("process_start", 100, r"C:\Users\Public\Samples\s.exe", 5000, guid="{100}"),
            ev("process_start", 110, r"C:\Users\Public\Samples\s.exe", 100, guid="{110}", parent_guid="{100}"),
        ])

    def renames(self, pid, count, start=0):
        """count renames in the folder: the watcher's change plus the audit event naming the pid."""
        ev, events = self.ev, []
        for i in range(start, start + count):
            old = f"{FOLDER}\\doc{i}.txt"
            events.append(ev("fs_change", None, path=old + ".locked", old_path=old, action="renamed"))
            events.append(ev("file_access", pid, "x.exe", path=old, access="delete", mask=0x10000))
        return events


class SampleModeTest(unittest.TestCase):
    def test_audit_case_renames_by_an_outside_process_are_not_the_samples(self):
        run = SampleRun()
        run.start_sample()
        run.engine.feed(run.renames(900, 30))
        tree = {p["pid"] for p in run.engine.tree()}
        self.assertEqual(tree, {100, 110})
        changes = run.engine.folder_changes()
        self.assertEqual(len(changes), 30)
        self.assertEqual({(c["pid"], c["attribution"]) for c in changes}, {(900, "outside")})
        self.assertNotIn("mass_rename", run.engine.matches)
        self.assertEqual(run.engine.verdict(), "clean")
        groups, _ids = rules.outside_activity(run.engine)
        self.assertEqual(groups[((900, "x.exe"), "renamed")], 30)

    def test_same_renames_by_the_sample_tree_are_malicious(self):
        run = SampleRun()
        run.start_sample()
        run.engine.feed(run.renames(110, 30))
        self.assertEqual(run.engine.verdict(), "malicious")
        self.assertIn("mass_rename", run.engine.matches)

    def test_outside_process_joins_the_tree_only_after_injection(self):
        run = SampleRun()
        run.start_sample()
        run.engine.feed(run.renames(900, 5))
        run.engine.feed([run.ev("remote_thread", 110, "s.exe", target_pid=900, target_image="other.exe")])
        run.engine.feed(run.renames(900, 25, start=5))
        changes = run.engine.folder_changes()
        self.assertEqual(Counter(c["attribution"] for c in changes), {"outside": 5, "sample": 25})
        proc = run.engine.procs[run.engine.by_pid[900]]
        self.assertTrue(proc["via"].startswith("injected by s.exe"))
        self.assertIn("mass_rename", run.engine.matches)
        self.assertIn("injection", run.engine.matches)

    def test_a_few_changes_are_information_only(self):
        run = SampleRun()
        run.start_sample()
        ev = run.ev
        run.engine.feed(run.renames(110, 2) + [
            ev("fs_change", None, path=f"{FOLDER}\\report.csv", action="added"),
            ev("file_create", 110, "s.exe", path=f"{FOLDER}\\report.csv"),
            ev("file_create", 100, "s.exe", path=r"C:\Users\u\AppData\Local\Temp\_MEI12345\python312.dll"),
        ])
        self.assertEqual(set(run.engine.matches), {"folder_changes"})
        self.assertEqual(run.engine.verdict(), "clean")

    def test_changes_without_a_matching_process_are_unknown(self):
        run = SampleRun()
        run.start_sample()
        ev = run.ev
        run.engine.feed([ev("fs_change", None, path=f"{FOLDER}\\doc1.txt", action="modified")])
        self.assertEqual(run.engine.folder_changes()[0]["attribution"], "unknown")
        # An audit event far away in time is not taken as the cause.
        late = ev("file_access", 110, "s.exe", path=f"{FOLDER}\\doc1.txt", access="write", mask=2)
        late["ts"] = "2026-12-19T10:00:30Z"
        run.engine.feed([late])
        self.assertEqual(run.engine.folder_changes()[0]["attribution"], "unknown")

    def test_mass_threshold_follows_folder_size(self):
        run = SampleRun(files=4)
        run.start_sample()
        run.engine.feed(run.renames(110, 3))  # 3 of 4 files
        self.assertIn("mass_rename", run.engine.matches)

    def test_run_status(self):
        run = SampleRun()
        self.assertEqual(run.engine.run_status()["state"], "not_started")
        run.start_sample()
        status = run.engine.run_status()
        self.assertEqual((status["state"], {p["pid"] for p in status["running"]}), ("running", {100, 110}))
        run.engine.feed([run.ev("process_end", 110, "s.exe", guid="{110}"),
                         run.ev("process_end", 100, "s.exe", guid="{100}")])
        self.assertEqual(run.engine.run_status()["state"], "finished")

    def test_sysmon_record_before_sample_start_is_adopted(self):
        run = SampleRun()
        ev = run.ev
        run.engine.feed([ev("process_start", 100, "s.exe", 5000, guid="{100}"),
                         ev("sample_start", 100, "s.exe", workdir=FOLDER)])
        self.assertEqual(run.engine.root, "{100}")

    def test_processes_before_the_sample_are_never_in_the_tree(self):
        run = SampleRun()
        ev = run.ev
        run.engine.feed([ev("process_start", 777, r"C:\Windows\notepad.exe", 3120, guid="{n}")])
        run.start_sample()
        self.assertNotIn(777, {p["pid"] for p in run.engine.tree()})


class EscapeTest(unittest.TestCase):
    """Processes the sample starts without being their parent must still count as its own."""

    def run_case(self, *steps):
        engine, ev = rules.Engine(sample_mode=True), Events()
        events = [ev("sample_start", 100, SAMPLE, workdir=FOLDER),
                  ev("process_start", 100, SAMPLE, 50, guid="{100}"),
                  ev("process_start", 1500, r"C:\Windows\System32\wbem\WmiPrvSE.exe", 600, guid="{wmi}",
                     snapshot=True),
                  ev("process_start", 1600, r"C:\Windows\System32\svchost.exe", 600, guid="{sched}", snapshot=True)]
        for step in steps:
            events.append(step(ev))
        engine.feed(events)
        return engine

    def joined(self, engine, pid):
        proc = engine.procs[engine.by_pid[pid]]
        return proc["scope"], proc["via"]

    def test_started_through_wmi(self):
        engine = self.run_case(lambda ev: ev("process_start", 700, r"C:\x\evil.exe", 1500, guid="{700}",
                                             parent_guid="{wmi}"))
        self.assertEqual(self.joined(engine, 700), (True, "started through WMI while the tree was running"))

    def test_wmi_child_after_the_tree_ended_is_not_the_samples(self):
        engine = self.run_case(lambda ev: ev("process_end", 100, SAMPLE, guid="{100}"),
                               lambda ev: ev("process_start", 700, r"C:\x\other.exe", 1500, guid="{700}",
                                             parent_guid="{wmi}"))
        self.assertFalse(self.joined(engine, 700)[0])

    def test_scheduled_task_runs_a_dropped_copy(self):
        copy = r"C:\Users\u\AppData\Local\Temp\updater.exe"
        engine = self.run_case(
            lambda ev: ev("file_create", 100, SAMPLE, path=copy),
            lambda ev: ev("process_start", 110, r"C:\Windows\System32\schtasks.exe", 100, guid="{110}",
                          parent_guid="{100}", command_line=f'schtasks /create /tn T /tr "\"{copy}\" child" /sc once'),
            lambda ev: ev("process_start", 800, copy, 1600, guid="{800}", parent_guid="{sched}",
                          command_line=f'"{copy}" child'))
        scope, via = self.joined(engine, 800)
        self.assertTrue(scope)
        self.assertTrue(via.startswith("started"), via)
        self.assertIn("scheduled_task", engine.matches)

    def test_service_from_a_command(self):
        engine = self.run_case(
            lambda ev: ev("process_start", 110, r"C:\Windows\System32\sc.exe", 100, guid="{110}", parent_guid="{100}",
                          command_line='sc create Upd binPath= "cmd /c C:\\ProgramData\\x.bat"'),
            lambda ev: ev("process_start", 900, r"C:\Windows\System32\cmd.exe", 640, guid="{900}",
                          command_line=r"C:\Windows\system32\cmd.exe /c C:\ProgramData\x.bat"))
        self.assertTrue(self.joined(engine, 900)[0])

    def test_wmic_command_and_unrelated_processes(self):
        engine = self.run_case(
            lambda ev: ev("process_start", 110, r"C:\Windows\System32\wbem\WMIC.exe", 100, guid="{110}",
                          parent_guid="{100}", command_line='wmic process call create "notepad.exe C:\\TestData\\a.txt"'),
            lambda ev: ev("process_start", 901, r"C:\Windows\System32\notepad.exe", 1700, guid="{901}",
                          command_line=r"C:\Windows\System32\notepad.exe C:\TestData\a.txt"),
            lambda ev: ev("process_start", 902, r"C:\Windows\System32\notepad.exe", 1700, guid="{902}",
                          command_line=r"notepad.exe"))
        self.assertTrue(self.joined(engine, 901)[0])
        self.assertFalse(self.joined(engine, 902)[0])  # a plain Notepad is not the one it asked for

    def test_tampering(self):
        for command in ("sc stop Sysmon64", "wevtutil cl Security", "taskkill /f /im UpdateHelper.exe",
                        'powershell Stop-ScheduledTask -TaskName "SandboxAgent"', "auditpol /clear /y"):
            engine = self.run_case(lambda ev: ev("process_start", 110, r"C:\Windows\System32\x.exe", 100,
                                                 guid="{110}", parent_guid="{100}", command_line=command))
            self.assertIn("tampering", engine.matches, command)
            self.assertEqual(engine.verdict(), "malicious")
        engine = self.run_case(lambda ev: ev("sensor_status", None, None, what="sysmon_stopped"))
        self.assertNotIn("tampering", engine.matches)  # nobody in the tree did it: a problem, not proof
        self.assertIn("Sysmon stopped", engine.sensor_problems()[0])
        self.assertEqual(report_verdict(engine), "inconclusive")

    def test_opening_the_agent(self):
        engine = self.run_case(lambda ev: ev("sensor_status", 100, SAMPLE, what="agent_accessed", access="0x1010"))
        self.assertEqual(set(engine.matches), {"agent_read"})  # reading only: listing programs does it too
        self.assertEqual(report_verdict(engine), "inconclusive")
        self.assertIn("opened the sandbox agent", engine.sensor_problems()[0])
        engine = self.run_case(lambda ev: ev("sensor_status", 100, SAMPLE, what="agent_accessed", access="0x1fffff"))
        self.assertIn("tampering", engine.matches)  # could stop it
        # Windows itself opens the agent all the time: not a problem, not a finding.
        engine = self.run_case(lambda ev: ev("sensor_status", 700, r"C:\Windows\System32\csrss.exe",
                                             what="agent_accessed", access="0x1fffff"))
        self.assertNotIn("tampering", engine.matches)
        self.assertEqual(engine.sensor_problems(), [])


def report_verdict(engine):
    import report
    return report.final_verdict(engine, {"status": "ended", "end_reason": "finished"})


class DetectorTest(unittest.TestCase):
    def test_stores_detections_and_rebuilds_after_a_restart(self):
        db = Database(":memory:")
        analysis_id = db.start_monitoring()["id"]
        ev = Events()

        def store(events):
            for e in events:
                del e["id"]
            return db.add_events(analysis_id, events)

        detector = rules.Detector(db)
        self.assertIsNone(detector.feed(analysis_id, store(ev.base())))
        found = detector.feed(analysis_id, store([ev.sample(), ev("dns_query", 6000, SAMPLE, query="a.b")]))
        self.assertEqual(found["verdict"], "clean")  # a network attempt is information only
        self.assertEqual([d["rule_id"] for d in found["detections"]], ["network"])
        self.assertEqual(db.get_analysis(analysis_id)["verdict"], "clean")

        # A new Detector knows nothing, as after a host restart: it must replay the stored events
        # to know that pid 6000 is the sample.
        detector = rules.Detector(db)
        found = detector.feed(analysis_id, store([ev("reg_value", 6000, SAMPLE, action="SetValue",
                                                     key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x")]))
        self.assertEqual(found["verdict"], "suspicious")  # one Run key alone
        self.assertEqual([d["rule_id"] for d in found["detections"]], ["run_key", "network"])
        self.assertEqual(len(db.get_detections(analysis_id)), 2)


if __name__ == "__main__":
    unittest.main()


class FakeInternetTest(unittest.TestCase):
    """Requests the fake internet answered, matched to processes by the source port Sysmon saw."""
    PROGRAM_SHA = "ab" * 32
    FILE_SHA = "cd" * 32

    def scan(self, *steps, order="sysmon_first"):
        ev = Events()
        events = [ev("sample_start", 100, SAMPLE, workdir=FOLDER),
                  ev("baseline_file", None, path=FOLDER + r"\\Documents\\Contacts.csv", sha256=self.FILE_SHA),
                  ev("process_start", 100, SAMPLE, 50, guid="{100}"),
                  ev("process_start", 700, r"C:\\Windows\\System32\\svchost.exe", 600, guid="{700}", snapshot=True)]
        for step in steps:
            pair = step(ev)
            events += pair if order == "sysmon_first" else pair[::-1]
        engine = rules.Engine(sample_mode=True)
        engine.feed(events)
        return engine

    @staticmethod
    def request(pid, src_port, kind="fake_http", **data):
        def make(ev):
            connect = ev("net_connect", pid, SAMPLE if pid == 100 else "svchost.exe", src_port=src_port,
                         dst_ip="192.168.56.1", dst_port=80, initiated=True)
            return [connect, ev(kind, None, src_port=src_port, **data)]
        return make

    def test_request_matched_in_either_order(self):
        for order in ("sysmon_first", "fake_first"):
            engine = self.scan(self.request(100, 50001, method="GET", host="c2.example.org", path="/", served="page"),
                              self.request(700, 50002, method="GET", host="msft.example", path="/", served="page"),
                              order=order)
            requests = {r["event"]["data"]["src_port"]: r for r in engine.requests()}
            self.assertTrue(requests[50001]["in_tree"], order)
            self.assertEqual(requests[50002]["process"]["pid"], 700)  # Windows: listed, not counted
            self.assertFalse(requests[50002]["in_tree"])
            self.assertEqual(set(engine.matches), {"network"}, order)
            self.assertEqual(engine.verdict(), "clean")

    def test_download_then_run(self):
        engine = self.scan(
            self.request(100, 50010, method="GET", host="cdn.example", path="/tool.exe", served="program",
                         served_sha256=self.PROGRAM_SHA),
            lambda ev: [ev("process_start", 110, r"C:\\Users\\x\\AppData\\Local\\Temp\\tool.exe", 100, guid="{110}",
                           parent_guid="{100}", hashes=f"SHA256={self.PROGRAM_SHA.upper()}")])
        self.assertIn("download", engine.matches)
        self.assertIn("run_download", engine.matches)
        self.assertEqual(engine.verdict(), "malicious")

    def test_downloaded_program_started_another_way_joins_the_tree(self):
        engine = self.scan(
            self.request(100, 50011, method="GET", host="cdn.example", path="/t.exe", served="program",
                         served_sha256=self.PROGRAM_SHA),
            lambda ev: [ev("process_start", 120, r"C:\\x\\t.exe", 1600, guid="{120}", hashes=f"SHA256={self.PROGRAM_SHA}")])
        proc = engine.procs["{120}"]
        self.assertTrue(proc["scope"])
        self.assertIn("downloaded", proc["via"])

    def test_test_folder_file_sent_away(self):
        engine = self.scan(self.request(100, 50020, method="POST", host="files.example", path="/up", served="page",
                                       body_size=900, part_sha256=f"{'ee' * 32},{self.FILE_SHA}"))
        self.assertIn("exfil", engine.matches)
        self.assertNotIn("upload", engine.matches)  # small
        self.assertEqual(engine.verdict(), "malicious")

    def test_large_upload(self):
        engine = self.scan(self.request(100, 50030, method="POST", host="x.example", path="/", served="page",
                                       body_size=50_000),
                          self.request(100, 50031, kind="fake_tcp", port=4444, size=60_000))
        self.assertEqual(len(engine.matches["upload"]), 2)
        self.assertEqual(engine.verdict(), "suspicious")

    def test_windows_download_is_not_the_sample(self):
        engine = self.scan(self.request(700, 50040, method="GET", host="u.example", path="/a.exe", served="program",
                                       served_sha256=self.PROGRAM_SHA))
        self.assertEqual(engine.matches, {})

    def test_vm_check_makes_a_clean_result_inconclusive(self):
        import report
        engine = self.scan(lambda ev: [ev("process_start", 130, r"C:\\Windows\\System32\\cmd.exe", 100, guid="{130}",
                                         parent_guid="{100}", command_line='cmd /c tasklist | findstr VBoxService')])
        self.assertIn("vm_check", engine.matches)
        self.assertEqual(engine.verdict(), "clean")
        self.assertEqual(report.final_verdict(engine, {"status": "ended", "end_reason": "finished"}), "inconclusive")
        harmless = self.scan(lambda ev: [ev("process_start", 131, r"C:\\Windows\\System32\\cmd.exe", 100,
                                           guid="{131}", parent_guid="{100}", command_line="cmd /c systeminfo")])
        self.assertNotIn("vm_check", harmless.matches)  # asking for system details is not looking for a VM

    def test_kvm_signs_count_as_a_vm_check(self):
        def matches(command):
            return self.scan(lambda ev: [ev("process_start", 130, r"C:\\Windows\\System32\\cmd.exe", 100, guid="{130}",
                                            parent_guid="{100}", command_line=command)]).matches
        for command in ("cmd /c tasklist | findstr qemu-ga", "driverquery | findstr /i virtio", "wmic bios | findstr KVM",
                        "getmac | findstr 52-54-00", "pnputil /enum-devices | findstr VEN_1AF4"):
            self.assertIn("vm_check", matches(command), command)
        for command in ("cmd /c copy kvmswitch.txt b.txt", "cmd /c echo 1525400", "getmac"):
            self.assertNotIn("vm_check", matches(command), command)

    def test_renamed_agent_and_sysmon_are_still_protected(self):
        for command in ("sc stop SvcHelper64", "taskkill /f /im UpdateHelper.exe",
                        "schtasks /end /tn UpdateHelper", "SvcHelper64.exe -u force"):
            engine = self.scan(lambda ev: [ev("process_start", 140, r"C:\\x\\x.exe", 100, guid="{140}",
                                             parent_guid="{100}", command_line=command)])
            self.assertIn("tampering", engine.matches, command)


class SpeedTest(unittest.TestCase):
    def test_many_renamed_files_stay_fast(self):
        import time
        ev, engine = Events(), rules.Engine(sample_mode=True)
        engine.feed([ev("sample_start", 100, SAMPLE, workdir=FOLDER), ev("process_start", 100, SAMPLE, 1, guid="{1}")]
                    + [ev("baseline_file", None, path=f"{FOLDER}\\f{i}.txt") for i in range(5000)])
        events = []
        for i in range(5000):
            events += [ev("fs_change", None, path=f"{FOLDER}\\f{i}.txt.enc", old_path=f"{FOLDER}\\f{i}.txt", action="renamed"),
                       ev("file_access", 100, SAMPLE, path=f"{FOLDER}\\f{i}.txt", access="delete", mask=65536)]
        started = time.perf_counter()
        for i in range(0, len(events), 500):  # batches, as the agent sends them
            engine.feed(events[i:i + 500])
        self.assertLess(time.perf_counter() - started, 5)
        self.assertIn("mass_rename", engine.matches)

    def test_crafted_command_lines_stay_fast(self):
        import re, time
        texts = ["Win32_Process " + "Create " * 4500, " -tr" * 8000, "sc " * 10000, "a" * 32000]
        patterns = [v for v in vars(rules).values() if isinstance(v, re.Pattern)] + rules.LAUNCH_CMDS
        patterns += [v for v in vars(rules.families).values() if isinstance(v, re.Pattern)]
        patterns += [row[1] for row in rules.families.COMMANDS + rules.families.REGISTRY + rules.families.FILES]
        texts += ["net user a " * 3000, "powershell -e " * 2300, "certutil -addstore " * 1700, "del /s " * 4500,
                  "\\" * 32000, "shutdown " * 3500, " format" * 4500]
        for pattern in patterns:
            for text in texts:
                started = time.perf_counter()
                pattern.search(text)
                self.assertLess(time.perf_counter() - started, 0.1, (pattern.pattern[:40], text[:20]))


class ReportTest(unittest.TestCase):
    """The report of the teacher's case, built from a database like a real run."""

    def make(self, end_reason, detail):
        import report
        db = Database(":memory:")
        analysis = db.create_analysis("s.exe", "ab" * 32, 10, 120, FOLDER, "x.bin")
        db.claim_waiting()
        trace = SampleRun()
        stored = []
        ev = trace.ev
        stored += ev.base() + [
            ev("process_start", 5000, r"C:\Program Files\Python312\pythonw.exe", 3120, snapshot=True),
            ev("process_start", 900, r"C:\Windows\System32\other.exe", 820, snapshot=True),
            ev("sample_start", 100, r"C:\Users\Public\Samples\s.exe", workdir=FOLDER),
            ev("process_start", 100, r"C:\Users\Public\Samples\s.exe", 5000, guid="{100}"),
            ev("process_start", 110, r"C:\Users\Public\Samples\s.exe", 100, guid="{110}", parent_guid="{100}"),
        ] + trace.renames(900, 30)
        for e in stored:
            del e["id"]
        db.add_events(analysis["id"], stored)
        db.finish(analysis["id"], "ended", end_reason, detail)
        return report.build(db, analysis["id"]), report

    def test_audit_case_report(self):
        r, report = self.make("finished", {"elapsed_s": 6.0, "time_limit_s": 120, "running_at_end": []})
        self.assertIn("| Sample's rights in the VM | normal user asked; the agent did not say", report.markdown(r))
        self.assertIn("| Fake internet | on: 0 DNS answers, 0 request(s)", report.markdown(r))
        self.assertEqual(r["network"]["fake_internet"], {"requests": [], "other_requests": {}, "dns_answered": 0})
        self.assertEqual(r["verdict"], "clean")
        text = "\n".join(r["reasons"])
        self.assertIn("30 file(s) renamed in the test folder by x.exe (PID 900)", text)
        self.assertEqual(r["test_folder"]["counts_by_attribution"], {"sample": 0, "outside": 30, "unknown": 0})
        self.assertEqual([p["pid"] for p in r["process_tree"]], [100, 110])
        self.assertIn("**outside the tree**", report.markdown(r))

    def test_indirectly_started_processes_are_in_the_report_tree(self):
        import report
        db, ev = Database(":memory:"), Events()
        analysis = db.create_analysis("s.exe", "ab" * 32, 10, 120, FOLDER, "x.bin")
        db.claim_waiting()
        copy = r"C:\Users\u\AppData\Local\Temp\updater.exe"
        events = [ev("sample_start", 100, SAMPLE, workdir=FOLDER),
                  ev("process_start", 1500, r"C:\Windows\System32\wbem\WmiPrvSE.exe", 600, guid="{wmi}", snapshot=True),
                  ev("process_start", 1600, r"C:\Windows\System32\svchost.exe", 600, guid="{sched}", snapshot=True),
                  ev("process_start", 100, SAMPLE, 50, guid="{100}"),
                  ev("process_start", 700, r"C:\x\evil.exe", 1500, guid="{700}", parent_guid="{wmi}"),
                  ev("process_start", 710, r"C:\x\child.exe", 700, guid="{710}", parent_guid="{700}"),
                  ev("file_create", 100, SAMPLE, path=copy),
                  ev("process_start", 800, copy, 1600, guid="{800}", parent_guid="{sched}", command_line=copy),
                  ev("remote_thread", 700, r"C:\x\evil.exe", target_pid=1600)]
        for e in events:
            del e["id"]
        db.add_events(analysis["id"], events)
        db.finish(analysis["id"], "ended", "finished", {})
        r = report.build(db, analysis["id"])
        # Each once, with its own children. svchost.exe was injected, so what it started hangs below it.
        tree = [(p["pid"], p["depth"]) for p in r["process_tree"]]
        self.assertEqual(tree, [(100, 0), (1600, 0), (800, 1), (700, 0), (710, 1)])
        via = {p["pid"]: p["via"] for p in r["process_tree"]}
        self.assertIn("WMI", via[700])
        self.assertIn("a file the tree wrote", via[800])
        self.assertIn("[started through WMI", report.markdown(r))

    def test_time_limit_is_reported(self):
        detail = {"elapsed_s": 120.0, "time_limit_s": 120,
                  "running_at_end": [{"pid": 110, "name": "s.exe", "start_event": 5}]}
        r, report = self.make("timeout", detail)
        self.assertTrue(any(line.startswith("INCOMPLETE") for line in r["reasons"]))
        self.assertIn("observation incomplete", report.markdown(r))
