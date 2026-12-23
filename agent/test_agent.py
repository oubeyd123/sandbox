"""Tests for the agent's Sysmon reading. Run from the agent folder: python -m unittest"""

import unittest

import tempfile
import time
from pathlib import Path

from unittest import mock

import agent
import collector
import sysmon

XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
<EventID>{eid}</EventID><EventRecordID>{rid}</EventRecordID></System><EventData>{data}</EventData></Event>"""


def event(eid, rid=7, **fields):
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in fields.items())
    return XML.format(eid=eid, rid=rid, data=data)


class SysmonTest(unittest.TestCase):
    def convert(self, eid, **fields):
        return sysmon.convert(*sysmon.parse(event(eid, **fields))[1:])

    def test_process_start(self):
        e = self.convert(1, UtcTime="2026-12-17 20:30:08.818", ProcessId=42, ParentProcessId=7,
                         Image="C:\\a.exe", CommandLine="a.exe /x", ProcessGuid="{g}")
        self.assertEqual((e["kind"], e["ts"], e["pid"], e["ppid"], e["image"]),
                         ("process_start", "2026-12-17T20:30:08.818Z", 42, 7, "C:\\a.exe"))
        self.assertEqual(e["data"]["command_line"], "a.exe /x")
        self.assertNotIn("user", e["data"])  # missing fields are left out

    def test_registry_kinds(self):
        self.assertEqual(self.convert(12, EventType="CreateKey")["kind"], "reg_key")
        self.assertEqual(self.convert(12, EventType="DeleteValue")["kind"], "reg_value")
        self.assertEqual(self.convert(13, EventType="SetValue", Details="x")["data"]["value"], "x")

    def test_remote_thread_uses_source_process(self):
        e = self.convert(8, SourceProcessId=5, SourceImage="s.exe", TargetProcessId=9)
        self.assertEqual((e["pid"], e["image"], e["data"]["target_pid"]), (5, "s.exe", 9))

    def test_sysmon_and_audit_sensor_events(self):
        self.assertEqual(self.convert(4, State="Stopped")["data"], {"what": "sysmon_state", "state": "Stopped"})
        self.assertEqual(self.convert(16)["data"]["what"], "sysmon_config_changed")
        cleared = collector.audit_reader("C:\\TestData")(1102, {})
        self.assertEqual((cleared["kind"], cleared["data"]["what"]), ("sensor_status", "security_log_cleared"))

    def test_unused_event_and_bad_numbers(self):
        self.assertIsNone(self.convert(6))
        self.assertIsNone(self.convert(17))
        self.assertIsNone(self.convert(5, ProcessId="x")["pid"])

    def test_long_text_is_cut(self):
        e = self.convert(1, CommandLine="a" * 40_000)
        self.assertEqual(len(e["data"]["command_line"]), sysmon.MAX_TEXT)

    def test_reads_a_real_windows_log(self):
        newest = sysmon.newest_record_id("System")
        self.assertGreater(newest, 10)
        _, last, seen = sysmon.read_after(newest - 5, "System")
        self.assertGreaterEqual(last, newest)
        self.assertEqual(seen, 5)
        self.assertEqual(sysmon.read_after(newest + 10**9, "System"), ([], newest + 10**9, 0))
        # Only the listed event IDs come back; the converter sees each of them.
        seen_ids = []
        sysmon.read_after(newest - 50, "System", converter=lambda eid, f: seen_ids.append(eid),
                          event_ids=[7036])
        self.assertTrue(all(eid == 7036 for eid in seen_ids))


class FloodTest(unittest.TestCase):
    def test_a_flood_of_events_does_not_stop_the_sending(self):
        # Windows writes events faster than the agent reads them: there is always a full page left.
        flood = lambda last, **options: ([{"n": last}], last + 500, 500)
        with mock.patch.object(sysmon, "read_after", flood), mock.patch.object(agent, "READ_SECONDS", 0.1):
            started = time.monotonic()
            events, last, behind = agent.read_log(0)
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(behind)
        self.assertEqual(last, len(events) * 500)  # the next round goes on where this one stopped

    def test_reading_starts_just_before_the_sample(self):
        """Preparation noise is skipped, and the sample is launched after the log position is taken."""
        calls = []
        note = lambda name, result: lambda *a, **k: (calls.append(name), result)[1]
        process = mock.Mock(pid=42, returncode=0)
        sent = []

        def send(session, url, pending):
            sent.extend(pending)
            raise agent.SessionGone()

        with mock.patch.object(agent, "prepare_task", note("prepare", ([], None, "s.exe"))), \
                mock.patch.object(sysmon, "newest_record_id", note("position", 9)), \
                mock.patch.object(agent, "running_processes", note("processes", [])), \
                mock.patch.object(collector, "launch", note("launch", process)), \
                mock.patch.object(sysmon, "read_after", lambda last, **k: ([], last, 0)), \
                mock.patch.object(agent, "send", send):
            with self.assertRaises(agent.SessionGone):
                agent.stream(None, "http://x", 1, {"test_folder": "C:\\T", "sha256": "0", "sample_name": "s.exe"})
        self.assertEqual(calls, ["prepare", "position", "position", "processes", "launch"])
        self.assertEqual([e["kind"] for e in sent], ["sample_start", "sample_exit", "metrics"])
        self.assertEqual(sent[0]["data"]["rights"], "normal user")  # the task did not ask for administrator


class RenamedSysmonTest(unittest.TestCase):
    def test_sensor_check_uses_the_configured_name(self):
        with mock.patch.object(agent, "SYSMON_SERVICE", "SvcHelper64"):
            self.assertEqual(agent.SensorCheck().service, "SvcHelper64")
        self.assertEqual(agent.SensorCheck("Other").service, "Other")

    def test_mouse_waits_before_moving(self):
        with mock.patch("ctypes.windll.user32.SetCursorPos") as move:
            collector.Mouse()()  # the first move comes after a few seconds, not at once
        move.assert_not_called()


class RightsTest(unittest.TestCase):
    def test_limited_token_has_no_administrator_power(self):
        import win32security
        token = collector.limited_token()
        groups = {win32security.ConvertSidToStringSid(sid): attrs
                  for sid, attrs in win32security.GetTokenInformation(token, win32security.TokenGroups)}
        for sid in collector.ADMINISTRATORS:
            if sid in groups:
                self.assertTrue(groups[sid] & win32security.SE_GROUP_USE_FOR_DENY_ONLY, sid)
        level, _ = win32security.GetTokenInformation(token, win32security.TokenIntegrityLevel)
        self.assertEqual(win32security.ConvertSidToStringSid(level), collector.MEDIUM)
        privileges = win32security.GetTokenInformation(token, win32security.TokenPrivileges)
        names = {win32security.LookupPrivilegeName(None, luid) for luid, _ in privileges}
        self.assertEqual(names, {"SeChangeNotifyPrivilege"})

    def test_opening_the_agent_is_reported(self):
        fields = {"UtcTime": "2026-12-23 10:00:00.000", "SourceProcessId": "100", "SourceImage": "C:\\x\\s.exe",
                  "TargetProcessId": "5000", "GrantedAccess": "0x1010"}
        event = sysmon.convert(10, fields)
        self.assertEqual((event["kind"], event["pid"], event["data"]["what"]), ("sensor_status", 100, "agent_accessed"))
        self.assertIsNone(sysmon.convert(10, {**fields, "GrantedAccess": "0x1000"}))  # only asks its name


class SensorCheckTest(unittest.TestCase):
    def test_reports_each_change_once(self):
        states = iter(["running", "stopped", "stopped", "running"])
        service = mock.Mock()
        service.status.side_effect = lambda: next(states)
        check = agent.SensorCheck()
        seen = []
        with mock.patch.object(agent.psutil, "win_service_get", return_value=service):
            for _ in range(4):
                check.checked = 0
                seen += [e["data"]["what"] for e in check()]
        self.assertEqual(seen, ["sysmon_stopped", "sysmon_running"])


class SessionTokenTest(unittest.TestCase):
    def test_hello_sets_the_session_token(self):
        session = mock.Mock(headers={})
        session.post.return_value.json.return_value = {"analysis_id": 3, "session": "abc", "task": None}
        self.assertEqual(agent.say_hello(session, "http://x"), (3, None))
        self.assertEqual(session.headers["X-Session-Token"], "abc")


class CollectorTest(unittest.TestCase):
    def test_audit_event_becomes_file_access(self):
        convert = collector.audit_reader("C:\\TestData")
        xml = event(4663, ObjectName="C:\\TestData\\a.txt", AccessMask="0x10000", ProcessId="0x384",
                    ProcessName="C:\\x\\evil.exe", ObjectType="File")
        e = convert(*sysmon.parse(xml)[1:])
        self.assertEqual((e["kind"], e["pid"], e["image"]), ("file_access", 900, "C:\\x\\evil.exe"))
        self.assertEqual(e["data"]["access"], "delete")
        outside = event(4663, ObjectName="C:\\TestDataOther\\a.txt", AccessMask="0x2", ProcessId="0x1")
        self.assertIsNone(convert(*sysmon.parse(outside)[1:]))
        read_only = event(4663, ObjectName="C:\\TestData\\a.txt", AccessMask="0x1", ProcessId="0x1")
        self.assertIsNone(convert(*sysmon.parse(read_only)[1:]))

    def test_watcher_reports_renames_with_both_names(self):
        # A watcher cannot be stopped (closing its handle blocks), so the folder is left behind.
        folder = tempfile.mkdtemp(prefix="watcher-test-")
        if True:
            Path(folder, "a.txt").write_text("x")
            watcher = collector.FolderWatcher(folder)
            watcher.start()
            time.sleep(0.3)
            Path(folder, "a.txt").rename(Path(folder, "a.txt.locked"))
            Path(folder, "b.txt").write_text("y")
            time.sleep(0.5)
            changes = [(e["data"]["action"], Path(e["data"]["path"]).name, Path(e["data"].get("old_path", "")).name)
                       for e in watcher.drain()]
            self.assertIn(("renamed", "a.txt.locked", "a.txt"), changes)
            self.assertIn(("added", "b.txt", ""), changes)

    def test_baseline_and_safe_sample_name(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "doc.txt").write_text("hello")
            files = collector.baseline(folder)
            self.assertEqual(files[0]["data"]["sha256"][:8], "2cf24dba")
            saved = collector.save_sample(b"MZ", "..\\..\\bad name", folder)
            self.assertEqual((saved.parent, saved.name), (Path(folder), "bad_name.exe"))


if __name__ == "__main__":
    unittest.main()
