"""Tests for the agent API and the dashboard API. Run from this folder: python -m unittest"""

import unittest
from unittest import mock

from fastapi.testclient import TestClient

import agent_api
import dashboard_api
import live
from db import Database

TOKEN = "t0ken"
# The test client sends "testserver" as the host of a WebSocket unless told otherwise.
ORIGIN = {"origin": "http://127.0.0.1:8001", "host": "127.0.0.1:8001"}


def ev(kind="process_start", **extra):
    return {"kind": kind, "ts": "2026-12-17T20:00:00Z", "pid": 4, "image": "a.exe", "data": {}, **extra}


agent_api_time = [1000.0]


class ApiTest(unittest.TestCase):
    def setUp(self):
        clock = mock.patch.object(agent_api, "clock", lambda: agent_api_time[0])
        clock.start()
        self.addCleanup(clock.stop)
        self.db = Database(":memory:")
        broadcaster = live.Broadcaster()
        self.agent = TestClient(agent_api.create_app(self.db, broadcaster, TOKEN),
                                headers={"X-Agent-Token": TOKEN})
        self.dash = TestClient(dashboard_api.create_app(self.db, broadcaster),
                               base_url="http://127.0.0.1:8001")

    def hello(self):
        agent_api_time[0] += 10  # past the one-hello-per-second limit
        reply = self.agent.post("/agent/hello", json={"computer": "vm"}).json()
        self.agent.headers["X-Session-Token"] = reply["session"]
        return reply["analysis_id"]

    def test_hidden_characters_are_made_visible(self):
        analysis_id = self.hello()
        name = "C:\\x\\photo\u202egpj.exe\x1b]0;owned\x07"
        self.assertEqual(self.post(analysis_id, [ev(image=name, data={"k\x00": "a\x1bb"})]).status_code, 204)
        stored = self.dash.get(f"/api/analyses/{analysis_id}/events").json()[0]
        self.assertEqual(stored["image"], "C:\\x\\photo?gpj.exe?]0;owned?")
        self.assertEqual(stored["data"], {"k?": "a?b"})

    def test_event_limit_per_analysis(self):
        analysis_id = self.hello()
        with mock.patch.object(agent_api, "MAX_EVENTS", 5):
            for _ in range(3):
                self.assertEqual(self.post(analysis_id, [ev(), ev()]).status_code, 204)
        kinds = [e["kind"] for e in self.dash.get(f"/api/analyses/{analysis_id}/events").json()]
        self.assertEqual(kinds, ["process_start"] * 4 + ["sensor_status"])

    def test_task_says_which_rights(self):
        for as_admin in (False, True):
            a = self.db.create_analysis("s.exe", "ab" * 32, 100, 60, "C:/TestData", "x.bin", as_admin=as_admin)
            agent_api_time[0] += 10
            task = self.agent.post("/agent/hello", json={}).json()["task"]
            self.assertIs(task["as_admin"], as_admin)
            self.db.finish(a["id"], "ended", "finished", {})

    def test_vm_cannot_send_fake_internet_events(self):
        analysis_id = self.hello()
        for kind in ("fake_http", "fake_dns", "fake_tls", "fake_tcp"):  # only this PC writes those
            self.assertEqual(self.post(analysis_id, [ev(kind)]).status_code, 422, kind)

    def test_hello_is_limited(self):
        self.hello()
        self.assertEqual(self.agent.post("/agent/hello", json={}).status_code, 429)

    def test_events_need_the_session_token(self):
        analysis_id = self.hello()
        good = self.agent.headers["X-Session-Token"]
        for token in ("", "wrong", good + "x"):
            self.agent.headers["X-Session-Token"] = token
            self.assertEqual(self.post(analysis_id, [ev()]).status_code, 404)
        self.agent.headers["X-Session-Token"] = good
        self.assertEqual(self.post(analysis_id, [ev()]).status_code, 204)
        self.assertEqual(self.post(analysis_id + 1, [ev()]).status_code, 404)  # not another session's

    def post(self, analysis_id, events):
        return self.agent.post(f"/agent/tasks/{analysis_id}/events", json={"events": events})

    def test_wrong_or_missing_token(self):
        for headers in ({"X-Agent-Token": "nope"}, {"X-Agent-Token": ""}):
            self.assertEqual(self.agent.post("/agent/hello", json={}, headers=headers).status_code, 401)

    def test_events_are_stored(self):
        analysis_id = self.hello()
        self.assertEqual(self.post(analysis_id, [ev(), ev("metrics", data={"cpu": 5.0})]).status_code, 204)
        events = self.dash.get(f"/api/analyses/{analysis_id}/events").json()
        self.assertEqual([e["kind"] for e in events], ["process_start", "metrics"])
        self.assertEqual(events[1]["data"], {"cpu": 5.0})

    def test_bad_events_are_refused(self):
        analysis_id = self.hello()
        for bad in (ev("format_disk"), ev(extra_field=1), ev(image="x" * 2000), ev(pid=-1),
                    ev(data={"nested": {"a": 1}})):
            self.assertEqual(self.post(analysis_id, [bad]).status_code, 422, bad)
        self.assertEqual(self.post(analysis_id, [ev()] * 2001).status_code, 422)
        big = self.agent.post(f"/agent/tasks/{analysis_id}/events", content=b"{" + b" " * 1_000_001,
                              headers={"Content-Type": "application/json"})
        self.assertEqual(big.status_code, 413)

    def test_new_hello_ends_the_old_session(self):
        first = self.hello()
        second = self.hello()
        self.assertEqual(self.post(first, [ev()]).status_code, 404)
        self.assertEqual(self.post(second, [ev()]).status_code, 204)
        statuses = {a["id"]: a["status"] for a in self.dash.get("/api/analyses").json()}
        self.assertEqual(statuses, {first: "ended", second: "monitoring"})

    def test_websocket_sends_stored_then_live_events(self):
        analysis_id = self.hello()
        self.post(analysis_id, [ev()])
        with self.dash.websocket_connect(f"/ws/analyses/{analysis_id}", headers=ORIGIN) as ws:
            snapshot = ws.receive_json()
            self.assertEqual((snapshot["type"], len(snapshot["events"])), ("snapshot", 1))
            self.post(analysis_id, [ev("dns_query", data={"query": "x.invalid"})])
            live_message = ws.receive_json()
            self.assertEqual(live_message["events"][0]["data"]["query"], "x.invalid")
            self.hello()  # a new session ends this one
            self.assertEqual(ws.receive_json()["analysis"]["status"], "ended")

    def test_detections_are_stored_and_sent_live(self):
        analysis_id = self.hello()
        self.post(analysis_id, [ev(pid=3120, image="explorer.exe", data={"snapshot": True})])
        with self.dash.websocket_connect(f"/ws/analyses/{analysis_id}", headers=ORIGIN) as ws:
            self.assertEqual(ws.receive_json()["detections"], [])
            self.post(analysis_id, [
                ev(pid=6000, ppid=3120, image="s.exe"),
                ev("reg_value", pid=6000, data={"action": "SetValue",
                                                "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x"})])
            self.assertEqual(ws.receive_json()["type"], "events")
            found = ws.receive_json()
            self.assertEqual((found["type"], found["verdict"]), ("detections", "suspicious"))
            self.assertEqual(found["detections"][0]["mitre"], "T1547.001")
        stored = self.dash.get(f"/api/analyses/{analysis_id}/detections").json()
        self.assertEqual(stored[0]["event_ids"], [3])
        self.assertEqual(self.dash.get(f"/api/analyses/{analysis_id}").json()["verdict"], "suspicious")

    def test_websocket_refuses_other_websites(self):
        analysis_id = self.hello()
        for headers in ({"origin": "https://evil.example", "host": "127.0.0.1:8001"},
                        {"host": "127.0.0.1:8001"}):
            with self.assertRaises(Exception):
                with self.dash.websocket_connect(f"/ws/analyses/{analysis_id}", headers=headers) as ws:
                    ws.receive_json()

    def test_dashboard_refuses_other_host_names(self):
        self.assertEqual(self.dash.get("/api/analyses", headers={"host": "evil.example"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
