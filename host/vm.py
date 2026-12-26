"""Controls the lab VM through VBoxManage: state, restore, start, power off."""

import os
import re
import shutil
import subprocess
import time

import config

LABEL = "VirtualBox"
OFF_STATES = {"poweroff", "aborted"}
SAVED_STATES = {"saved", "aborted-saved"}
BUSY = re.compile(r"object is not ready|session is not locked|E_ACCESSDENIED", re.I)


class VMError(Exception):
    """VBoxManage failed, or the VM did not reach the expected state."""


def unavailable():
    """Why this PC cannot use VirtualBox, or None."""
    if os.path.exists(config.VBOXMANAGE) or shutil.which(config.VBOXMANAGE):
        return None
    return "VirtualBox is not installed"


def _vbox(*args, timeout=120):
    try:
        result = subprocess.run(
            [config.VBOXMANAGE, *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        raise VMError(f"VBoxManage not found at {config.VBOXMANAGE}") from None
    except subprocess.TimeoutExpired:
        raise VMError(f"VBoxManage {args[0]} took longer than {timeout} s") from None
    if result.returncode != 0:
        raise VMError(f"VBoxManage {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def _vbox_when_unlocked(*args, wait=30):
    """Run a command, retrying while VirtualBox still holds the VM's lock.

    The lock outlives the "poweroff" state by a few seconds.
    """
    deadline = time.monotonic() + wait
    while True:
        try:
            return _vbox(*args)
        except VMError as error:
            if "lock" not in str(error).lower() or time.monotonic() > deadline:
                raise
            time.sleep(1)


def _read(*args, wait=20):
    """Run a command that only reads, retrying while VirtualBox is switching the VM on or off.

    In those moments it answers "The object is not ready" although nothing is wrong.
    """
    deadline = time.monotonic() + wait
    while True:
        try:
            return _vbox(*args)
        except VMError as error:
            if not BUSY.search(str(error)) or time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def _info():
    return _read("showvminfo", config.VM_NAME, "--machinereadable")


def _wait_for(states, timeout=60):
    deadline = time.monotonic() + timeout
    while (current := state()) not in states:
        if time.monotonic() > deadline:
            raise VMError(f"VM is '{current}' after {timeout} s, expected {sorted(states)}")
        time.sleep(0.5)


def state():
    """Return VirtualBox's own state name: poweroff, running, paused, saved..."""
    match = re.search(r'^VMState="(.*)"', _info(), re.MULTILINE)
    if not match:
        raise VMError("VBoxManage did not report a VM state")
    return match.group(1)


def snapshots():
    """Return the names of all snapshots of the VM."""
    return re.findall(r'^SnapshotName[-\d]*="(.*)"', _info(), re.MULTILINE)


def power_off():
    """Cut the power. Unsaved work in the VM is lost. Does nothing if it is off."""
    current = state()
    if current in OFF_STATES:
        return
    if current in SAVED_STATES:
        _vbox_when_unlocked("discardstate", config.VM_NAME)
    else:
        _vbox("controlvm", config.VM_NAME, "poweroff")
    _wait_for(OFF_STATES)


def restore(snapshot=config.SNAPSHOT):
    """Power off and go back to the snapshot. Everything done since is lost."""
    # Checked before powering off, so a wrong name never costs a running VM.
    if snapshot not in snapshots():
        raise VMError(f"VM '{config.VM_NAME}' has no snapshot named '{snapshot}'")
    power_off()
    _vbox_when_unlocked("snapshot", config.VM_NAME, "restore", snapshot)
    current = state()
    if current != "poweroff":
        raise VMError(
            f"VM is '{current}' after the restore, expected 'poweroff'. "
            "Take the snapshot while the VM is shut down."
        )


def start(headless=False):
    """Start the VM, in a VirtualBox window unless headless."""
    _vbox_when_unlocked("startvm", config.VM_NAME, "--type", "headless" if headless else "gui")
    _wait_for({"running"})


def readiness(snapshot=config.SNAPSHOT):
    """Can an analysis start, and is the clean snapshot isolated? For the dashboard."""
    if snapshot not in snapshots():
        return {"ready": False, "state": state(), "problems": [
            f"The clean snapshot {snapshot} does not exist yet. Shut the VM down and take it first."]}
    info = _read("snapshot", config.VM_NAME, "showvminfo", snapshot)
    problems = []
    for number, setting in re.findall(r"^NIC (\d):\s+(.*)$", info, re.MULTILINE):
        if setting.strip() != "disabled" and "Host-only" not in setting:
            problems.append(f"Network card {number} is on in the clean snapshot: samples could reach the internet.")
    clipboard = re.search(r"^Clipboard Mode:\s+(.*)$", info, re.MULTILINE)
    if clipboard and clipboard.group(1).strip().lower() != "disabled":
        problems.append("The shared clipboard is on in the clean snapshot: samples could read what you copy.")
    if re.search(r'^\s*Location: ".*\.iso"', info, re.MULTILINE | re.IGNORECASE):
        problems.append("The setup CD is still in the clean snapshot: samples can read the agent's password from it. "
                        "Run host\\finish-snapshot.ps1.")
    if re.search(r"^(OHCI|EHCI|xHCI) USB:\s+enabled", info, re.MULTILINE):
        problems.append("A USB controller is on in the clean snapshot: more virtual hardware a sample could attack. "
                        "Run host\\finish-snapshot.ps1.")
    return {"ready": True, "state": state(), "problems": problems}


def details():
    """Facts that identify the VM and the snapshot it runs from, for the report."""
    info = _info()

    def value(key):
        match = re.search(rf'^"?{re.escape(key)}"?="?(.*?)"?$', info, re.MULTILINE)
        return match.group(1) if match else None

    return {
        "vm": config.VM_NAME, "vm_uuid": value("UUID"), "state": value("VMState"),
        "current_snapshot": value("CurrentSnapshotName"),
        "current_snapshot_uuid": value("CurrentSnapshotUUID"),
        "memory_mb": value("memory"), "cpus": value("cpus"), "os_type": value("ostype"),
        "nic1": value("nic1"), "nic2": value("nic2"), "nic3": value("nic3"),
        "clipboard": value("clipboard"), "draganddrop": value("draganddrop"),
        "hypervisor": f"VirtualBox {_vbox('--version').strip()}",
    }
