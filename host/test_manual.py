"""Tests for the manual session."""

import hashlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import job_disc
import manual

SOURCE = Path(__file__).resolve().parent.parent / "samples" / "manual" / "manual_test.cs"


class ManualTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patch = mock.patch.object(manual, "BUILT", self.folder / "built")
        patch.start()
        self.addCleanup(patch.stop)
        manual.BUILT.mkdir()
        for file in (manual.BUILT / manual.MENU, *manual.files()):
            file.write_bytes(b"MZ" + file.name.encode())

    def names(self, sample):
        run = self.folder / hashlib.sha256(sample.read_bytes()).hexdigest()[:8]
        run.mkdir()
        job_disc.build({"id": 1, "file_name": "x.exe", "sha256": hashlib.sha256(sample.read_bytes()).hexdigest(),
                        "sample_file": str(sample), "timeout_s": 30, "test_folder": r"C:\\TestData"}, run / "job.iso")
        listing = subprocess.run(["xorriso", "-indev", str(run / "job.iso"), "-find", "/", "-type", "f"],
                                 capture_output=True, encoding="utf-8", check=True).stdout
        return {line.strip("'").lstrip("/") for line in listing.split()}

    def test_the_menu_brings_the_samples(self):
        self.assertEqual(self.names(manual.BUILT / manual.MENU),
                         {"job.json", "sample.bin", *(f"samples/{name}.exe" for name in manual.SAMPLES)})

    def test_any_other_program_does_not(self):
        other = self.folder / "manual_test.exe"  # the name alone is not enough
        other.write_bytes(b"MZ something else")
        self.assertEqual(self.names(other), {"job.json", "sample.bin"})

    def test_missing_samples_are_named(self):
        self.assertIsNone(manual.missing())
        manual.files()[0].unlink()
        self.assertIn("07_harmless_report.exe", manual.missing())

    def test_same_list_as_the_menu(self):
        self.assertEqual(tuple(re.findall(r'\{ "(\w+)",', SOURCE.read_text(encoding="utf-8"))), manual.SAMPLES)


if __name__ == "__main__":
    unittest.main()
