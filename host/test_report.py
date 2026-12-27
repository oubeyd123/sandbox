"""The report: relationships by name, versions, the web page, and the same bytes from the same log.

The acceptance tests named T2, T3, T4 and T8 are simulated here with made-up events. They are not a run on the VM.
"""

import html.parser
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import db as db_module
import report
import report_html
import rules
from db import Database
from test_quality import FILES, FOLDER, SAMPLE, Program

BASE_HASH = "c0" * 32
OTHER = r"C:\Windows\System32\other.exe"


def store(steps, end_reason="finished", detail=None, vm="kvm", fake_net=False, path=":memory:", name="s.exe"):
    """Save a made-up run the way a real one is saved, with the steps the host logs."""
    program = Program()
    steps(program)
    db = Database(path)
    analysis_id = db.create_analysis(name, "ab" * 32, 10, 120, FOLDER, "x.bin", vm=vm, fake_net=fake_net)["id"]
    db.log_step(analysis_id, "snapshot_restored_before", snapshot="win10-lite-v1", vm="sbx",
                current_snapshot="win10-lite-v1", current_snapshot_uuid=BASE_HASH, hypervisor="KVM (QEMU 10.2.1)",
                base_windows_build="19045.6456", base_tools={"sysmon": "15.15", "python": "3.12.10"})
    db.claim_waiting()
    db.log_step(analysis_id, "agent_connected", computer="PC", windows="10.0.19045", agent="1.2")
    db.add_events(analysis_id, [{k: v for k, v in e.items() if k != "id"} for e in program.events])
    db.finish(analysis_id, "ended", end_reason, detail or {"elapsed_s": 6.0})
    return db, analysis_id


def built(steps, **how):
    return report.build(*store(steps, **how))


def rename(p, path, pid, image=SAMPLE):
    p.add("fs_change", path=path + ".enc", old_path=path, action="renamed")
    p.add("file_access", pid, image, path=path, access="delete")


def outside(p):
    p.add("process_start", 900, OTHER, 4, guid="{900}", snapshot=True)
    for path in FILES:
        rename(p, path, 900, OTHER)


def relations(r):
    return {c["actor"]["relationship"] for c in r["test_folder"]["changes"]}


class RelationshipTest(unittest.TestCase):
    def test_t2_child_renames_original_files(self):
        def steps(p):
            p.run("child.exe")
            for path in FILES:
                rename(p, path, p.next_pid)
        r = built(steps)
        self.assertEqual((r["verdict"], relations(r)), ("malicious", {"Descendant"}))
        finding = r["findings"][0]
        self.assertEqual({e["actor"]["pid"] for e in finding["evidence"]}, {201})
        actor = finding["actors"][0]
        self.assertEqual((actor["name"], actor["guid"]), ("child.exe", "{201}"))
        self.assertEqual([(s["pid"], s["relationship"]) for s in actor["chain"]], [(201, "Descendant"), (100, "Sample")])
        self.assertIn(f"child.exe PID 201 (start #{actor['start_event']}), Descendant", " ".join(r["reasons"]))

    def test_t2_the_programs_own_30_files_are_named_but_not_counted(self):
        def steps(p):  # samples/source/23_child_renames_30.cs
            own = [f"{FOLDER}\\t2_{i:02}.txt" for i in range(30)]
            for path in own:
                p.change("added", path)
            p.run("child.exe")
            for path in own:
                rename(p, path, p.next_pid)
        r = built(steps)
        self.assertEqual(r["verdict"], "clean")
        renames = [c["actor"] for c in r["test_folder"]["changes"] if c["action"] == "renamed"]
        self.assertEqual([(x["pid"], x["relationship"]) for x in renames], [(201, "Descendant")] * 30)

    def test_t3_outside_process_is_unrelated(self):
        r = built(outside)
        self.assertEqual((r["verdict"], relations(r)), ("clean", {"Unrelated"}))
        group = r["outside_activity"][0]
        self.assertEqual((group["relationship"], group["actor"]["pid"], group["actor"]["guid"]),
                         ("Unrelated", 900, "{900}"))
        self.assertTrue(group["actor"]["start_event"])
        text = " ".join(r["reasons"])
        self.assertIn("Relationship: Unrelated", text)
        self.assertIn("other.exe PID 900", text)
        self.assertIn("do not change its verdict", text)

    def test_a_gap_makes_an_outside_process_unknown(self):
        gaps = {"events lost": lambda p: p.add("sensor_status", what="events_lost", count=3),
                "Sysmon stopped": lambda p: p.add("sensor_status", what="sysmon_stopped"),
                "folder watcher lost changes": lambda p: p.add("fs_change", action="overflow", path=FOLDER)}
        for name, gap in gaps.items():
            with self.subTest(name):
                r = built(lambda p: (outside(p), gap(p)))
                self.assertEqual((r["verdict"], relations(r)), ("inconclusive", {"Unknown"}))
                self.assertTrue(r["collection_gaps"])
        for how in ({"detail": {"elapsed_s": 6, "monitoring_problems": ["the agent in the VM stopped reporting"]}},
                    {"end_reason": "vm_stopped", "detail": {"elapsed_s": 6}}):
            r = built(outside, **how)
            self.assertEqual((r["verdict"], relations(r)), ("inconclusive", {"Unknown"}))
            self.assertIn("Unknown, not Unrelated", " ".join(r["reasons"]))

    def test_a_process_with_no_recorded_start_is_unknown(self):
        def steps(p):
            for path in FILES:
                rename(p, path, 777, OTHER)
        r = built(steps)
        self.assertEqual((r["verdict"], relations(r)), ("inconclusive", {"Unknown"}))
        self.assertEqual(r["test_folder"]["changes"][0]["actor"]["pid"], 777)

    def test_t4_indirect_launch_is_linked_and_cites_the_evidence(self):
        ids = {}

        def steps(p):
            p.run(r"schtasks /create /tn x /tr C:\x\job.exe /sc once")
            ids["evidence"] = len(p.events)
            p.add("process_start", 1600, r"C:\Windows\System32\svchost.exe", 600, guid="{sched}", snapshot=True)
            p.add("process_start", 800, r"C:\x\job.exe", 1600, guid="{800}", parent_guid="{sched}",
                  command_line=r"C:\x\job.exe")
            p.add("process_start", 801, r"C:\x\sub.exe", 800, guid="{801}", parent_guid="{800}", command_line="sub")
            for path in FILES[:10]:
                rename(p, path, 800, r"C:\x\job.exe")
            for path in FILES[10:]:
                rename(p, path, 801, r"C:\x\sub.exe")
        r = built(steps)
        self.assertEqual((r["verdict"], relations(r)), ("malicious", {"Linked"}))
        self.assertEqual({c["actor"]["link_event"] for c in r["test_folder"]["changes"]}, {ids["evidence"]})
        chain = next(p for p in r["process_tree"] if p["pid"] == 801)["chain"]
        self.assertEqual([(s["pid"], s["relationship"]) for s in chain],
                         [(801, "Linked"), (800, "Linked"), (201, "Descendant"), (100, "Sample")])
        self.assertIn(f"Linked by #{ids['evidence']}", report.markdown(r))

    def test_wmi_launch_cites_its_own_start_record(self):
        def steps(p):
            p.add("process_start", 1500, r"C:\Windows\System32\wbem\WmiPrvSE.exe", 600, guid="{wmi}", snapshot=True)
            p.add("process_start", 700, r"C:\x\evil.exe", 1500, guid="{700}", parent_guid="{wmi}")
        row = next(p for p in built(steps)["process_tree"] if p["pid"] == 700)
        self.assertEqual((row["relationship"], row["link_event"]), ("Linked", row["start_event"]))

    def test_injected_process_is_linked_only_from_the_injection_on(self):
        def steps(p):
            p.add("process_start", 900, OTHER, 4, guid="{900}", snapshot=True)
            for path in FILES[:5]:
                rename(p, path, 900, OTHER)
            p.add("remote_thread", 100, SAMPLE, target_pid=900, target_image=OTHER)
            for path in FILES[5:]:
                rename(p, path, 900, OTHER)
        r = built(steps)
        names = [c["actor"]["relationship"] for c in r["test_folder"]["changes"]]
        self.assertEqual(names, ["Unrelated"] * 5 + ["Linked"] * 15)
        self.assertEqual(r["test_folder"]["counts_by_attribution"], {"sample": 15, "outside": 5, "unknown": 0})

    def test_every_timeline_row_names_its_process(self):
        r = built(lambda p: p.change("added", FOLDER + r"\a.csv").add("sample_exit", 100, SAMPLE, exit_code=0))
        self.assertEqual({(e["actor"]["pid"], e["actor"]["relationship"]) for e in r["timeline"]}, {(100, "Sample")})


class VersionTest(unittest.TestCase):
    def test_versions_come_from_the_run_not_from_now(self):
        db, analysis_id = store(lambda p: p)
        before = report.build(db, analysis_id)["versions"]
        self.assertEqual(before, {
            "tool": db_module.TOOL_VERSION, "rules": rules.RULES_VERSION, "agent": "1.2", "windows": "10.0.19045",
            "computer": "PC", "vm": "sbx", "hypervisor": "KVM (QEMU 10.2.1)", "base_image": "win10-lite-v1",
            "base_sha256": BASE_HASH, "snapshot_id": None, "base_windows_build": "19045.6456", "base_variant": None,
            "base_defender": None, "base_sealed_at": None, "base_tools": {"sysmon": "15.15", "python": "3.12.10"}})
        self.assertIn("| Tools in the base image | `python 3.12.10, sysmon 15.15` |",
                      report.markdown(report.build(db, analysis_id)))
        with mock.patch.object(db_module, "TOOL_VERSION", "99"), mock.patch.object(rules, "RULES_VERSION", "99"):
            db.finish(analysis_id, "ended", "finished", {"elapsed_s": 6.0})
            self.assertEqual(report.build(db, analysis_id)["versions"], before)

    def test_what_was_not_recorded_is_said(self):
        db = Database(":memory:")
        analysis_id = db.create_analysis("s.exe", "ab" * 32, 10, 120, FOLDER, "x.bin", vm="virtualbox")["id"]
        db.log_step(analysis_id, "vm_before_state", current_snapshot="Ready", current_snapshot_uuid="1234-uuid")
        db.finish(analysis_id, "failed", "failed", {}, "VM did not start")
        r = report.build(db, analysis_id)
        self.assertEqual((r["versions"]["tool"], r["versions"]["base_sha256"], r["versions"]["snapshot_id"]),
                         (db_module.TOOL_VERSION, None, "1234-uuid"))
        self.assertIn("| Windows build | `not recorded` |", report.markdown(r))
        report_html.page(r)

    def test_t8_same_log_gives_the_same_bytes(self):
        def steps(p):
            outside(p)
            p.run("cmd /c vssadmin delete shadows /all").run("schtasks /create /tn x /tr a.exe /sc onlogon")
            p.each(12, lambda q, f: q.change("modified", f))
        with tempfile.TemporaryDirectory() as folder:
            db, analysis_id = store(steps, path=str(Path(folder) / "sandbox.db"))
            db._conn.close()
            results = []
            for seed in ("1", "2"):  # another order of sets, as in another start of Python
                subprocess.run([sys.executable, "report.py", str(analysis_id), "--db", str(Path(folder) / "sandbox.db")],
                               check=True, capture_output=True, cwd=Path(__file__).parent,
                               env={**os.environ, "PYTHONHASHSEED": seed})
                made = Path(folder) / "reports" / str(analysis_id)
                results.append({f.name: f.read_bytes() for f in made.iterdir()})
            self.assertEqual(set(results[0]), {"report.json", "report.md", "report.html"})
            for name in results[0]:
                self.assertEqual(results[0][name], results[1][name], name)


class Page(html.parser.HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.attributes, self.ids = set(), [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attributes += attrs
        self.ids += [value for key, value in attrs if key == "id"]


class HtmlTest(unittest.TestCase):
    EVIL = "<script>alert(1)</script>\"'><img src=http://x.example/a.png onerror=alert(2)>"

    def test_hostile_text_stays_text(self):
        def steps(p):
            p.run(f"cmd /c {self.EVIL}", image=f"C:\\{self.EVIL}.exe")
            p.change("added", f"{FOLDER}\\{self.EVIL}").change("added", f"{FOLDER}\\gpj\u202efdp.exe")
            p.change("added", FOLDER + "\\" + "A" * 20000).change("added", f"{FOLDER}\\half\ud800pair\x07 #1")
            p.add("dns_query", 100, SAMPLE, query=self.EVIL, status="0")
        db, analysis_id = store(steps, name=self.EVIL)
        with tempfile.TemporaryDirectory() as folder:
            paths = report.write(db, analysis_id, Path(folder))
            self.assertEqual(set(paths), {"json", "markdown", "html"})
            json.loads(paths["json"].read_text(encoding="utf-8"))
            text = paths["html"].read_text(encoding="utf-8")
        page = Page(text)
        self.assertFalse(page.tags & {"script", "img", "iframe", "object", "link", "base", "form", "svg"}, page.tags)
        self.assertFalse([k for k, _ in page.attributes if k.startswith("on") or k == "src"])
        self.assertTrue(all(v.startswith("#e") for k, v in page.attributes if k == "href"))
        self.assertNotIn("<script", text)
        self.assertNotIn("\u202e", text)
        self.assertIn("gpj[U+202E]fdp.exe", text)
        self.assertNotIn("A" * 1000, text)
        self.assertIn("more characters", text)
        self.assertIn("default-src 'none'", text)
        self.assertEqual(len(page.ids), len(set(page.ids)))

    def test_every_link_has_a_target_and_the_parts_are_in_order(self):
        text = report_html.page(built(outside))
        page = Page(text)
        self.assertLessEqual({v[1:] for k, v in page.attributes if k == "href"}, set(page.ids))
        order = [text.index(part) for part in ("NO THREAT DETECTED", ">Reasons<", "End of the observation", "Process tree",
                                               ">Timeline<", "<h2>Sample<", ">Versions", "Proof of the VM reset")]
        self.assertEqual(order, sorted(order))
        self.assertIn(BASE_HASH, text)
        self.assertIn("Unrelated", text)

    def test_failed_run_without_events(self):
        db = Database(":memory:")
        analysis_id = db.create_analysis("s.exe", "ab" * 32, 10, 120, FOLDER, "x.bin")["id"]
        db.finish(analysis_id, "failed", "failed", None, "VM did not start")
        self.assertIn("The sample's process was not seen.", report_html.page(report.build(db, analysis_id)))


class KvmTest(unittest.TestCase):
    @staticmethod
    def tries_the_network(p):
        p.add("dns_query", 100, SAMPLE, query="a.example", status="1460")
        p.add("net_connect", 100, SAMPLE, protocol="tcp", initiated=True, dst_ip="203.0.113.10", dst_port=443)

    def test_network_attempts_without_a_network_stay_clean(self):
        r = built(self.tries_the_network)
        self.assertEqual(r["verdict"], "clean")
        everything = json.dumps(r) + report.markdown(r) + report_html.page(r)
        self.assertIn("This VM has no network", everything)
        self.assertNotIn("fake internet was off", everything.lower())
        # With a fake internet that should have answered, silence is still a blind spot.
        self.assertEqual(built(self.tries_the_network, vm="virtualbox", fake_net=True)["verdict"], "inconclusive")
        self.assertIn("fake internet was off", json.dumps(built(lambda p: p, vm="virtualbox")))

    def test_stated_limits(self):
        r = built(lambda p: p)
        for text in (report.markdown(r), report_html.page(r)):
            for part in ("Ankh Tech", "19045.6456", "no network", "fakes its parent"):
                self.assertIn(part, text)
        self.assertEqual(built(lambda p: p, vm="virtualbox")["stated_limits"], [report.PARENT_LIMIT])


if __name__ == "__main__":
    unittest.main()
