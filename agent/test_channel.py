"""Tests for the serial channel. They need no Windows: python -m unittest test_channel

On Linux the Windows modules are replaced by empty stand-ins, so agent.py can be loaded too.
"""

import hashlib
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

if sys.platform != "win32":
    for name in ("pywintypes", "win32api", "win32con", "win32event", "win32process", "win32security",
                 "win32file", "win32evtlog"):
        sys.modules.setdefault(name, mock.MagicMock())

import agent
import channel
import collector


def event(kind="fs_change", **data):
    return {"kind": kind, "ts": "2026-12-27T10:00:00.000Z", "pid": 5, "ppid": None, "image": "C:\\a.exe", "data": data}


class Port:
    """Collects the lines. With gate set, a write waits until the gate opens."""

    def __init__(self, gate=None):
        self.data, self.gate = b"", gate

    def write(self, data):
        if self.gate:
            self.gate.wait(5)
        self.data += data

    def lines(self):
        return [json.loads(line) for line in self.data.decode("utf-8").splitlines()]

    def wait(self, test, seconds=5):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if test(self.lines()):
                return self.lines()
            time.sleep(0.01)
        raise AssertionError(f"not seen in {self.lines()[-5:]}")


class EncodeTest(unittest.TestCase):
    def test_compact_and_complete(self):
        body = channel.encode_event(event(path="C:\\é.txt", n=1, ok=True))
        self.assertNotIn(b": ", body)
        self.assertEqual(json.loads(body), event(path="C:\\é.txt", n=1, ok=True))

    def test_long_lines_are_shortened(self):
        for text in ("a" * 40_000, "é" * 32_768, "\x00" * 32_768, "\U0001f98a" * 32_768):
            body = channel.encode_event(event(a=text, b=text, short="keep"))
            data = json.loads(body)["data"]
            self.assertLess(len(body), 64_000)
            self.assertIs(data["truncated"], True)
            self.assertEqual(data["short"], "keep")
            self.assertLessEqual(len(data["a"]), channel.MAX_TEXT)

    def test_surrogates_and_long_image(self):
        out = json.loads(channel.encode_event({**event(path="a\ud800b", pair="\ud83e\udd8a"), "image": "x" * 2000}))
        self.assertEqual(out["data"]["path"], "a\ufffdb")
        self.assertEqual(out["data"]["pair"], "\U0001f98a")
        self.assertEqual(len(out["image"]), 1024)
        self.assertTrue(out["data"]["truncated"])


class SenderTest(unittest.TestCase):
    def sender(self, gate=None, **options):
        port = Port(gate)
        sender = channel.Sender(port, "42", "PC", "10.0.19045", **options)
        return port, sender

    def test_hello_then_numbered_events(self):
        port, sender = self.sender()
        sender.start()
        sender.put([event(i=i) for i in range(50)])
        lines = port.wait(lambda found: len(found) == 51)
        self.assertEqual(lines[0], {"n": 0, "type": "hello", "v": 1, "run": "42", "computer": "PC",
                                    "windows": "10.0.19045", "agent": channel.VERSION})
        self.assertEqual([line["n"] for line in lines], list(range(51)))
        self.assertEqual([line["event"]["data"]["i"] for line in lines[1:]], list(range(50)))

    def test_overflow_drops_the_oldest_and_says_so(self):
        port, sender = self.sender(max_events=10)
        sender.put([event("sample_start")] + [event(i=i) for i in range(30)])
        sender.start()
        lines = port.wait(lambda found: len(found) == 12)
        self.assertEqual(lines[1]["event"]["data"], {"what": "events_lost", "count": 21})
        self.assertEqual(lines[2]["event"]["kind"], "sample_start")  # never dropped
        self.assertEqual([line["event"]["data"]["i"] for line in lines[3:]], list(range(21, 30)))
        self.assertEqual([line["n"] for line in lines], list(range(12)))
        self.assertEqual((sender.bytes, sender.waiting), (0, 0))

    def test_overflow_by_size(self):
        _, sender = self.sender(max_bytes=5000)
        sender.put([event(text="x" * 1000) for _ in range(20)])
        self.assertLessEqual(sender.bytes, 5000)
        self.assertEqual(sender.lost + sender.waiting, 20)

    def test_dropped_heartbeats_are_not_lost_events(self):
        _, sender = self.sender(max_events=3)
        sender.put([event("metrics", behind=False) for _ in range(9)])
        self.assertEqual((sender.lost, sender.waiting, len(sender.queue)), (0, 0, 3))

    def test_behind_while_events_are_queued(self):
        port, sender = self.sender()
        sender.put([event("metrics", behind=False), event(i=1), event("metrics", behind=False),
                    event("metrics", behind=True)])
        sender.start()
        lines = port.wait(lambda found: len(found) == 5)
        self.assertEqual([line["event"]["data"].get("behind") for line in lines[1:]], [True, None, False, True])

    def test_put_does_not_wait_for_the_port(self):
        gate = threading.Event()
        port, sender = self.sender(gate)
        sender.start()
        started = time.monotonic()
        sender.put([event(i=i) for i in range(1000)])
        self.assertLess(time.monotonic() - started, 1)
        gate.set()
        port.wait(lambda found: len(found) == 1001)


class PortTest(unittest.TestCase):
    def test_partial_writes_and_errors_lose_nothing(self):
        port = channel.SerialPort.__new__(channel.SerialPort)
        port.handle, written, calls = None, [], [0]

        def write(_handle, data):
            calls[0] += 1
            if calls[0] == 2:
                raise OSError("busy")
            written.append(data[:1000])
            return 0, len(data[:1000])

        port.api = mock.Mock(WriteFile=write)
        with mock.patch.object(channel.time, "sleep"), self.assertLogs(level="ERROR"):
            port.write(bytes(range(256)) * 20)
        self.assertEqual(b"".join(written), bytes(range(256)) * 20)

    def test_opening_is_tried_again(self):
        answers = iter([OSError("in use"), OSError("in use"), "port"])

        def opener(_name):
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer

        self.assertEqual(channel.open_port(pause=0, opener=opener), "port")


class JobTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.disc = Path(folder.name)
        self.job = {"v": 1, "run": "42", "sample_file": "sample.bin", "sample_name": "unknown.exe",
                    "sha256": hashlib.sha256(b"MZ").hexdigest(), "timeout": 120, "test_folder": "C:\\TestData",
                    "as_admin": False, "test_outside": False}
        (self.disc / "sample.bin").write_bytes(b"MZ")
        (self.disc / "job.json").write_text(json.dumps(self.job))

    def test_good_job(self):
        job = channel.read_job(self.disc)
        channel.check_job(job)
        self.assertEqual((channel.run_of(job), channel.read_sample(self.disc, job)), ("42", b"MZ"))

    def test_bad_jobs(self):
        for change in ({"v": 2}, {"run": "4a"}, {"sample_file": "..\\x"}, {"sample_file": "../x"}, {"sha256": "0"},
                       {"test_folder": "C:\\a'b"}, {"test_folder": "TestData"}, {"sample_name": None},
                       {"as_admin": "yes"}):
            with self.subTest(change), self.assertRaises(ValueError):
                channel.check_job({**self.job, **change})
        with self.assertRaises(ValueError):
            channel.read_sample(self.disc, {**self.job, "sha256": "0" * 64})

    def test_disc_is_waited_for(self):
        answers = iter([None, OSError("not ready"), "D:\\"])

        def finder():
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer

        self.assertEqual(channel.wait_for_disc(5, 0, finder), "D:\\")
        self.assertIsNone(channel.wait_for_disc(0, 0, lambda: None))

    def run_agent(self, disc, until):
        """run_serial with everything of Windows replaced. Returns the lines and the launches."""
        port, launches = Port(), []
        process = mock.Mock(pid=77, returncode=0)
        process.poll.return_value = 0

        def launch(*_args):
            launches.append(port.lines()[0]["type"])  # the hello went out before the sample started
            return process

        folder = self.disc / "agent"
        folder.mkdir(exist_ok=True)
        patches = [mock.patch.object(channel, "open_port", lambda: port),
                   mock.patch.object(channel, "wait_for_disc", lambda: disc),
                   mock.patch.object(agent, "FOLDER", folder),
                   mock.patch.object(agent, "SAMPLES", str(self.disc / "downloads")),
                   mock.patch.object(agent, "SensorCheck", lambda: lambda: []),
                   mock.patch.object(agent.sysmon, "newest_record_id", lambda log: 0),
                   mock.patch.object(agent.sysmon, "read_after", lambda last, **k: ([], last, 0)),
                   mock.patch.object(agent, "running_processes", lambda: []),
                   mock.patch.object(collector, "prepare_folder"), mock.patch.object(collector, "FolderWatcher"),
                   mock.patch.object(collector, "baseline", lambda folder: []),
                   mock.patch.object(collector, "Mouse"), mock.patch.object(collector, "launch", launch)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        collector.FolderWatcher.return_value.drain.return_value = []
        stop, measure = threading.Event(), agent.metrics

        def metrics(behind=False):
            if stop.is_set():
                raise SystemExit  # ends the agent's endless loop with the test
            return measure(behind)

        patch = mock.patch.object(agent, "metrics", metrics)
        patch.start()
        self.addCleanup(patch.stop)
        thread = threading.Thread(target=agent.run_serial, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        return port.wait(until), launches

    def test_whole_run(self):
        lines, launches = self.run_agent(self.disc, lambda found: len(found) >= 4)
        kinds = [line["event"]["kind"] for line in lines[1:]]
        self.assertEqual((lines[0]["run"], kinds[:3]), ("42", ["sample_start", "sample_exit", "metrics"]))
        self.assertEqual(launches, ["hello"])

    def test_the_sample_is_never_started_twice(self):
        (self.disc / "agent").mkdir()
        (self.disc / "agent" / "launched-42").touch()
        lines, launches = self.run_agent(self.disc, lambda found: len(found) >= 3)
        self.assertEqual((lines[1]["event"]["data"]["what"], launches), ("events_lost", []))

    def test_no_disc_gives_only_heartbeats(self):
        lines, launches = self.run_agent(None, lambda found: len(found) >= 3)
        self.assertEqual([line.get("event", {}).get("kind") for line in lines[:3]], [None, "metrics", "metrics"])
        self.assertEqual((lines[0]["run"], launches), ("", []))

    def test_wrong_sample_is_an_error_not_a_launch(self):
        (self.disc / "sample.bin").write_bytes(b"other")
        lines, launches = self.run_agent(self.disc, lambda found: len(found) >= 3)
        self.assertEqual((lines[1]["event"]["kind"], launches), ("sample_error", []))

    def test_unreadable_job(self):
        (self.disc / "job.json").write_text("{")
        lines, launches = self.run_agent(self.disc, lambda found: len(found) >= 3)
        self.assertEqual((lines[1]["event"]["kind"], launches), ("sample_error", []))


if __name__ == "__main__":
    unittest.main()
