"""Tests for the threat level."""

import unittest

import rules
import threat


class ThreatTest(unittest.TestCase):
    def level(self, *found):
        return threat.rate(rules.verdict_of(found), found)["level"]

    def test_ladder(self):
        self.assertEqual(self.level(), 0)
        self.assertEqual(self.level("shell", "network", "folder_changes"), 0)  # information only
        self.assertEqual(self.level("run_key"), 1)
        self.assertEqual(self.level("exe_dropped", "recon"), 2)
        self.assertEqual(self.level("mass_modify"), 2)
        self.assertEqual(self.level("run_key", "scheduled_task"), 3)  # malicious only together
        self.assertEqual(self.level("defender"), 3)
        self.assertEqual(self.level("defender", "new_account"), 4)
        self.assertEqual(self.level("mass_rename"), 4)

    def test_every_rule_fits_its_verdict(self):
        for rule in rules.RULES:
            verdict, level = rules.verdict_of([rule]), self.level(rule)
            self.assertIn(level, {"clean": {0}, "suspicious": {1, 2}, "malicious": {3, 4}}[verdict], rule)

    def test_critical_rules_exist_and_are_high(self):
        for rule in threat.CRITICAL:
            self.assertEqual(rules.RULES[rule].severity, rules.HIGH)

    def test_unclear_run_is_not_ranked_and_never_called_harmless(self):
        for verdict in ("inconclusive", None):
            result = threat.rate(verdict, ["shell"])
            self.assertIsNone(result["level"])
            self.assertIn("does not mean", result["why"])

    def test_order_of_the_findings_does_not_matter(self):
        self.assertEqual(threat.rate("malicious", ["mass_delete", "shadow_delete"]),
                         threat.rate("malicious", ["shadow_delete", "mass_delete"]))


if __name__ == "__main__":
    unittest.main()
