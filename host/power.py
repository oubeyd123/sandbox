"""Keeps the PC awake during an analysis, and notices if it slept anyway (Linux only).

A sleeping PC freezes the VM and its clocks, so a run that was interrupted by sleep cannot be trusted.
On Windows this does nothing.
"""

import shutil
import subprocess
import sys
import time

SLEPT_SECONDS = 2  # the two clocks below drift apart by less than this while the PC is awake
# Closing the lid needs its own lock, which some accounts may not take: then only the first two.
LOCKS = ("sleep:idle:handle-lid-switch", "sleep:idle")


def _asleep_so_far():
    """Seconds the PC has slept since it was switched on, or None where that is not known."""
    if not hasattr(time, "CLOCK_BOOTTIME"):
        return None
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)


class SleepGuard:
    def __init__(self):
        self._lock, self._before = None, None

    def start(self):
        """Block sleep. Returns a sentence if that did not work, else None."""
        self.stop()
        self._before = _asleep_so_far()
        if not sys.platform.startswith("linux"):
            return None
        tool = shutil.which("systemd-inhibit")
        if not tool:
            return "systemd-inhibit was not found, so this PC may go to sleep during the scan"
        for what in LOCKS:
            # "cat" waits for this process: if Fennec crashes, its input closes and the lock goes away.
            lock = subprocess.Popen([tool, f"--what={what}", "--who=Fennec", "--why=A scan is running",
                                     "--mode=block", "cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            try:
                lock.wait(0.5)
            except subprocess.TimeoutExpired:
                self._lock = lock  # still running, so it holds the lock
                return None if what == LOCKS[0] else "closing the lid can still put this PC to sleep"
            lock.stdin.close()
        return "this PC did not allow Fennec to block sleep"

    def stop(self):
        lock, self._lock = self._lock, None
        if lock:
            lock.stdin.close()
            try:
                lock.wait(5)
            except subprocess.TimeoutExpired:
                lock.kill()
                lock.wait()

    def slept(self):
        """Seconds this PC slept since start(), or 0."""
        now = _asleep_so_far()
        if now is None or self._before is None or now - self._before < SLEPT_SECONDS:
            return 0
        return round(now - self._before)
