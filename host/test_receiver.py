"""Tests for the serial port's receiver, with a real Unix socket and no VM."""

import hashlib
import json
import os
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import config
import event_schema
import live
import receiver
import rules
from db import Database

EVENT = {"kind": "fs_change", "ts": "2026-12-27T10:00:00.000Z", "pid": None, "ppid": None, "image": None,
         "data": {"path": "C:\\TestData\\a.txt", "action": "added"}}


def hello(run="1", n=0, **extra):
    return json.dumps({"n": n, "type": "hello", "v": 1, "run": run, "computer": "PC", "windows": "10.0.19045", **extra}).encode() + b"\n"


def line(n, **data):
    return json.dumps({"n": n, "type": "event", "event": {**EVENT, "data": {**EVENT["data"], **data}}}).encode() + b"\n"


class LinesTest(unittest.TestCase):
    def test_split_and_joined_lines(self):
        lines = receiver.Lines()
        self.assertEqual([lines.feed(part) for part in (b"on", b"e\ntw", b"o\nthree\nfo", b"ur\n")],
                         [[], [b"one"], [b"two", b"three"], [b"four"]])

    def test_too_long_line_is_dropped_once_and_the_next_one_read(self):
        big = b"x" * (receiver.MAX_LINE + 1)
        self.assertEqual(receiver.Lines().feed(big + b"\nok\n"), [None, b"ok"])  # in one read
        lines, out = receiver.Lines(), []
        for i in range(0, len(big) * 3, 5000):  # in many
            out += lines.feed((big * 3)[i:i + 5000])
            self.assertLessEqual(len(lines.rest), receiver.MAX_LINE)
        self.assertEqual(out + lines.feed(b"\nok\n"), [None, b"ok"])
        self.assertEqual(receiver.Lines().feed(big[1:] + b"\n"), [big[1:]])  # exactly the limit


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.p = receiver.Protocol(1)
        self.assertIsNotNone(self.p.read(hello()))

    def test_bad_lines_are_counted_and_skipped(self):
        bad = [None, b"{", b"\xff\xfe", b"[]", b"5", b"{}", b'{"n":1}', b'{"n":true,"type":"event"}', b"[" * 60000,
               b'{"n":-1,"type":"event"}', b'{"n":99999999999,"type":"event"}', b'{"n":1,"type":[]}',
               b'{"n":' + b"9" * 5000 + b"}"]
        for item in bad:
            self.assertIsNone(self.p.read(item))
        self.assertEqual((self.p.bad, self.p.missing), (len(bad), 0))
        self.assertIsNotNone(self.p.read(line(1)))

    def test_events_that_break_the_schema(self):
        for n, change in enumerate(({"kind": "format_disk"}, {"pid": -1}, {"more": 1}, {"image": "x" * 2000},
                                    {"data": {"a": {"b": 1}}}, {"data": {str(i): i for i in range(41)}}), 1):
            text = json.dumps({"n": n, "type": "event", "event": {**EVENT, **change}}).encode()
            self.assertIsNone(self.p.read(text), change)
        self.assertEqual((self.p.bad, self.p.missing), (6, 0))  # their numbers were read: no gap as well
        for n, number in ((7, b"NaN"), (8, b"Infinity"), (9, b"1e999")):
            self.assertIsNone(self.p.read(line(n, x=77).replace(b"77", number)), number)
        self.assertEqual(self.p.bad, 9)

    def test_gap_repeat_and_second_hello(self):
        self.assertIsNotNone(self.p.read(line(4)))
        self.assertEqual(self.p.missing, 3)
        self.assertIsNone(self.p.read(line(4)))
        self.assertEqual(self.p.repeated, 1)
        self.assertIsNone(self.p.read(hello()))
        self.assertEqual(self.p.extra_hellos, 1)
        self.assertIsNotNone(self.p.read(line(1)))  # the agent started again and counts from 0

    def test_nothing_counts_before_the_right_hello(self):
        p = receiver.Protocol(1)
        for item in (line(1), hello("2"), hello(run=1), hello(v=2), line(1)):
            self.assertIsNone(p.read(item))
        self.assertEqual((p.connected, p.bad), (False, 5))
        self.assertIn("version 2", p.refused)

    def test_half_a_unicode_pair_in_a_file_name(self):
        found = self.p.read(line(1, path="C:\\TestData\\\ud83d.txt"))
        self.assertEqual(found["data"]["path"], "C:\\TestData\\\ufffd.txt")
        self.assertEqual(self.p.read(line(2, path="\U0001f600"))["data"]["path"], "\U0001f600")
        self.assertEqual(self.p.lost, 0)


class SocketCase(unittest.TestCase):
    uids = None

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patch = mock.patch.object(config, "DATA", Path(folder.name) / "data")
        patch.start()
        self.addCleanup(patch.stop)
        self.db = Database(":memory:")
        self.id = self.db.create_analysis("s.exe", "00" * 32, 1, 30, "C:\\TestData", "x")["id"]
        broadcaster = live.Broadcaster()
        store = event_schema.event_store(self.db, broadcaster, rules.Detector(self.db))
        self.path = Path(folder.name) / "events.sock"
        self.receiver = receiver.Receiver(self.db, broadcaster, store, self.id, self.path, self.uids)
        self.receiver.listen()
        self.addCleanup(self.receiver.stop)

    def connect(self):
        link = socket.socket(socket.AF_UNIX)
        self.addCleanup(link.close)
        link.connect(str(self.path))
        return link

    def finish(self, link=None):
        self.receiver.expect_end()
        if link:
            link.close()
        return self.receiver.stop()

    def events(self, kind="fs_change"):
        return [e for e in self.db.get_events(self.id) if e["kind"] == kind]

    def losses(self):
        return [e["data"] for e in self.events("sensor_status") if e["data"]["what"] == "events_lost"]

    def until(self, check, seconds=5):
        deadline = time.monotonic() + seconds
        while not check():
            self.assertLess(time.monotonic(), deadline, "not reached in time")
            time.sleep(0.02)


class ReceiverTest(SocketCase):
    def test_good_run(self):
        link = self.connect()
        raw = hello() + b"".join(line(n) for n in range(1, 1201))
        link.sendall(raw)
        self.until(lambda: len(self.events()) == 1200)
        self.assertEqual(self.db.get_analysis(self.id)["status"], "running")
        numbers = self.finish(link)
        self.assertEqual((numbers["lines"], numbers["events"], numbers["bytes"], numbers["error"]), (1201, 1200, len(raw), None))
        self.assertEqual(self.losses(), [])
        kept = self.receiver.evidence.read_bytes()
        self.assertEqual((kept, numbers["sha256"]), (raw, hashlib.sha256(raw).hexdigest()))
        step = next(s for s in self.db.get_steps(self.id) if s["step"] == "agent_connected")
        self.assertEqual(step["detail"], {"computer": "PC", "windows": "10.0.19045", "agent": None})
        self.assertIs(self.receiver.stop(), numbers)  # a second stop changes nothing

    def test_socket_lets_qemu_in(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o666)

    def test_buffered_data_is_read_after_the_power_is_cut(self):
        link = self.connect()
        link.sendall(hello() + b"".join(line(n) for n in range(1, 301)) + b'{"n":301,"ty')
        numbers = self.finish(link)
        self.assertEqual((numbers["events"], numbers["bad"], numbers["cut_last_line"]), (300, 0, True))
        self.assertEqual(self.losses(), [])

    def test_every_kind_of_loss_is_stored_once(self):
        link = self.connect()
        link.sendall(hello() + b"junk\n" * 500 + line(3) + line(3) + hello() + line(1))
        self.finish(link)
        losses = self.losses()
        self.assertLessEqual(len(losses), 2)  # the first at once, the total at the end
        self.assertEqual({k: losses[-1][k] for k in ("unusable", "missing", "repeated", "restarts")},
                         {"unusable": 500, "missing": 2, "repeated": 1, "restarts": 1})
        self.assertEqual(len(self.events()), 2)

    def test_disconnect_nobody_asked_for(self):
        link = self.connect()
        link.sendall(hello() + line(1))
        link.close()
        self.until(self.losses)
        self.assertIn("vm_disconnected", [s["step"] for s in self.db.get_steps(self.id)])
        started = time.monotonic()
        self.receiver.stop()
        self.assertLess(time.monotonic() - started, 2)

    def test_stop_without_a_disconnect_or_a_connection(self):
        started = time.monotonic()
        self.assertFalse(self.finish()["connected"])
        self.assertLess(time.monotonic() - started, 2)

    def test_stop_while_the_vm_stays_on(self):
        self.connect().sendall(hello() + line(1))
        started = time.monotonic()
        self.assertEqual(self.finish()["events"], 1)
        self.assertLess(time.monotonic() - started, 3)

    def test_flood_stops_at_the_limit(self):
        with mock.patch.object(event_schema, "MAX_EVENTS", 50):
            link = self.connect()
            link.sendall(hello() + b"".join(line(n) for n in range(1, 2001)))
            numbers = self.finish(link)
        self.assertEqual((len(self.db.get_events(self.id)), numbers["limit_reached"]), (50, True))
        self.assertEqual(self.events("sensor_status")[0]["data"]["what"], "events_limit_reached")

    def test_byte_limit(self):
        with mock.patch.object(receiver, "MAX_BYTES", 5000):
            link = self.connect()
            link.sendall(hello() + b"".join(line(n) for n in range(1, 2001)))
            self.finish(link)
        self.assertEqual(self.receiver.evidence.stat().st_size, 5000)
        self.assertEqual([e["data"]["what"] for e in self.events("sensor_status")], ["events_limit_reached"])

    def test_wrong_run_id_does_not_start_the_analysis(self):
        link = self.connect()
        link.sendall(hello("999") + line(1))
        self.finish(link)
        self.assertEqual(self.db.get_analysis(self.id)["status"], "waiting")
        self.assertEqual(self.events(), [])
        self.assertTrue(self.losses())

    def test_storing_that_fails_is_reported(self):
        link = self.connect()
        with mock.patch.object(self.receiver, "store", side_effect=OSError("disk is full")):
            link.sendall(hello() + line(1))
            self.until(lambda: self.receiver.error)
        self.assertIn("disk is full", self.finish(link)["error"])


class StrangerTest(SocketCase):
    uids = {os.getuid() + 1}

    def test_another_account_is_refused(self):
        link = self.connect()
        try:
            link.sendall(hello() + line(1))
            self.assertEqual(link.recv(10), b"")
        except OSError:
            pass  # closed with our data unread
        self.until(lambda: self.receiver.strangers == 1)
        self.receiver.uids = {os.getuid()}  # the right one can still come after it
        good = self.connect()
        good.sendall(hello() + line(1))
        self.assertEqual(self.finish(good)["events"], 1)


class HttpAgentTest(unittest.TestCase):
    def test_cannot_take_a_serial_run(self):
        from fastapi.testclient import TestClient

        import agent_api
        db = Database(":memory:")
        waiting = db.create_analysis("s.exe", "00" * 32, 1, 30, "C:\\TestData", "x")
        agent = TestClient(agent_api.create_app(db, live.Broadcaster(), "t"), headers={"X-Agent-Token": "t"})
        with mock.patch.object(event_schema, "SERIAL_RUNS", {waiting["id"]}):
            self.assertEqual(agent.post("/agent/hello", json={}).status_code, 409)
        self.assertEqual(db.get_analysis(waiting["id"])["status"], "waiting")


if __name__ == "__main__":
    unittest.main()
