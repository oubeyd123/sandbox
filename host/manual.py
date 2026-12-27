"""Manual session: a scan whose program is a menu, from which you start harmless samples in the VM."""

import hashlib
from pathlib import Path

BUILT = Path(__file__).resolve().parent.parent / "samples" / "built"
MENU = "manual_test.exe"
# The same list as in samples/manual/manual_test.cs. Only these files ever go on the disc.
SAMPLES = ("07_harmless_report", "08_harmless_commands", "25_harmless_installer", "04_dropper", "06_mass_edit",
           "03_persistence", "05_child_does_it", "11_wmi_escape", "01_ransomware_like")


def files():
    return [BUILT / f"{name}.exe" for name in SAMPLES]


def missing():
    """Why a manual session cannot start, or None."""
    absent = [f.name for f in (BUILT / MENU, *files()) if not f.is_file()]
    return f"Not built yet: {', '.join(absent)}. Run samples/build.sh first." if absent else None


def extras(sha256):
    """What else goes on the job disc: the samples, only if the program is exactly our own menu."""
    menu = BUILT / MENU
    if missing() or hashlib.sha256(menu.read_bytes()).hexdigest() != sha256:
        return []
    return files()
