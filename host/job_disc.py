"""Makes the read-only disc that brings one sample and its job into the VM.

The sample can read this disc too, so there is no secret on it.
"""

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import manual
from vm import VMError

LABEL = "SBXJOB"
SAMPLE = "sample.bin"  # never the sample's own name: that one is only text inside job.json


def job(analysis):
    """The job.json of an analysis (a row of the database)."""
    return {"v": 1, "run": str(int(analysis["id"])), "sample_file": SAMPLE,
            "sample_name": analysis["file_name"], "sha256": analysis["sha256"],
            "timeout": analysis["timeout_s"], "test_folder": analysis["test_folder"],
            "as_admin": bool(analysis.get("as_admin")),
            "test_outside": analysis.get("test_outside") is True}  # only analyze.py can ask for it


def build(analysis, target):
    """Write the disc to target. The sample is only copied, never opened as a program."""
    target = Path(target)
    folder = target.parent / "disc"
    folder.mkdir(mode=0o700)
    try:
        shutil.copyfile(analysis["sample_file"], folder / SAMPLE)
        with open(folder / SAMPLE, "rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != analysis["sha256"]:
                raise VMError("The kept copy of the sample has changed since it was received")
        more = manual.extras(analysis["sha256"])
        if more:
            (folder / "samples").mkdir()
            for file in more:
                shutil.copyfile(file, folder / "samples" / file.name)
        (folder / "job.json").write_text(json.dumps(job(analysis)), encoding="utf-8")
        made = subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-J", "-r", "-V", LABEL,
                               "-o", str(target), str(folder)], capture_output=True, encoding="utf-8",
                              errors="replace", timeout=120)
        if made.returncode != 0:
            raise VMError(f"The job disc could not be made: {made.stderr.strip()[-500:]}")
    except FileNotFoundError as error:
        raise VMError(f"The job disc could not be made: {error}") from None
    except (OSError, subprocess.SubprocessError) as error:
        raise VMError(f"The job disc could not be made: {error}") from None
    finally:
        shutil.rmtree(folder, ignore_errors=True)
