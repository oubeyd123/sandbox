"""The plain-words story of the result page. Uses the labelled programs of the rule tests."""

import json
import unittest

import report
import rules
import story
import test_families
import test_quality
from db import Database


def stored(case, end_reason="finished", detail=None):
    """The report of a labelled program, saved and read back like a real scan."""
    image, steps = case if isinstance(case, tuple) else (test_quality.SAMPLE, case)
    program = test_quality.Program(image)
    steps(program)
    db = Database(":memory:")
    analysis = db.create_analysis("s.exe", "ab" * 32, 10, 120, test_quality.FOLDER, "x.bin")
    db.claim_waiting()
    db.add_events(analysis["id"], [{k: v for k, v in e.items() if k != "id"} for e in program.events])
    db.finish(analysis["id"], "ended", end_reason, detail or {"elapsed_s": 6.0})
    return report.build(db, analysis["id"])


class StoryTest(unittest.TestCase):
    def test_every_rule_has_plain_words(self):
        self.assertEqual(set(story.PLAIN), set(rules.RULES))
        areas = {area for area, _ in story.AREAS} | {None}
        for rule_id, (area, did, why) in story.PLAIN.items():
            self.assertIn(area, areas, rule_id)
            self.assertTrue(did[0].islower() and not did.endswith(".") and why.endswith("."), rule_id)

    def test_every_labelled_program_gets_a_story(self):
        for cases in (test_families.MALICIOUS, test_families.SUSPICIOUS, test_families.HARMLESS,
                      test_quality.THREATS, test_quality.HARMLESS):
            for name, case in cases.items():
                with self.subTest(name):
                    built = stored(case)
                    told = built["story"]
                    json.dumps(told)
                    report.markdown(built)
                    self.assertTrue(told["headline"].endswith("."))
                    shown = {s["rule"] for s in told["steps"]}
                    self.assertEqual({f["rule"] for f in built["findings"]} - {"shell"}, shown - {None})
                    marked = any(a["severity"] in ("high", "medium") for a in told["areas"])
                    self.assertEqual(marked, built["verdict"] in ("malicious", "suspicious"))
                    if built["verdict"] == "inconclusive":
                        self.assertTrue(told["limits"], "inconclusive, but no reason shown")

    def test_ransomware_story(self):
        told = stored(test_quality.THREATS["renames every file"])["story"]
        self.assertEqual(told["headline"], "This program renamed many files.")
        step = told["steps"][0]
        self.assertEqual(step["files"], {"touched": 20, "total": 20})
        self.assertEqual((step["examples"][0]["text"], step["examples"][0]["to"]), ("doc0.txt", "doc0.txt.locked"))
        self.assertEqual({a["id"]: a["severity"] for a in told["areas"]}["files"], "high")

    def test_nothing_is_told_twice(self):
        def program(p):
            p.run("vssadmin delete shadows /all").run("conhost.exe 0xffffffff").run("notepad a.txt")
            p.change("added", test_quality.FOLDER + r"\HOW_TO_DECRYPT.txt")
            p.add("dns_query", 100, test_quality.SAMPLE, query="a.example", status="1460")
        steps = {s["rule"]: s for s in stored(program)["story"]["steps"]}
        self.assertEqual([x["text"] for x in steps[None]["examples"]], ["notepad a.txt"])
        self.assertEqual(steps["ransom_note"]["examples"][0]["text"], "HOW_TO_DECRYPT.txt (new)")
        self.assertEqual(steps["network"]["examples"][0]["text"], "a.example (no answer)")

    def test_end_uses_the_clock_of_the_vm(self):
        def program(p):
            p.add("process_end", 100, test_quality.SAMPLE, guid="{100}")
            p.events[-1]["ts"] = "2026-12-26T10:00:04Z"
        built = stored(program, detail={"elapsed_s": 1.0})
        self.assertEqual((built["story"]["ended"]["after_s"], built["run"]["elapsed_s"]), (4.0, 4.0))
        self.assertEqual(stored(lambda p: p)["run"]["elapsed_s"], 6.0)  # no end seen: the PC's timing

    def test_steps_are_in_order_of_time(self):
        def program(p):
            p.key(test_quality.RUN).add("dns_query", 100, test_quality.SAMPLE, query="a.example", status="0")
            p.events[-2]["ts"], p.events[-1]["ts"] = "2026-12-26T10:00:02.400Z", "2026-12-26T10:00:02Z"
        self.assertEqual([s["after_s"] for s in stored(program)["story"]["steps"]], [2.0, 2.4])

    def test_time_limit_is_said(self):
        told = stored(lambda p: p, "timeout", {"elapsed_s": 120, "time_limit_s": 120, "running_at_end": []})["story"]
        self.assertIn("120 s time limit", told["limits"][0])

    def test_program_that_never_started(self):
        db = Database(":memory:")
        analysis = db.create_analysis("s.exe", "ab" * 32, 10, 120, test_quality.FOLDER, "x.bin")
        db.finish(analysis["id"], "failed", "failed", {}, "VM did not start")
        told = report.build(db, analysis["id"])["story"]
        self.assertIn("never started", told["headline"])
        self.assertEqual({a["text"] for a in told["areas"]}, {"Not checked"})


if __name__ == "__main__":
    unittest.main()
