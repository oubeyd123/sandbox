"""Controls the lab VM through libvirt's virsh, for KVM on Linux.

Same functions and results as vm.py (VirtualBox), so the rest of Fennec does not care which
one it uses. The VM, its network and its firewall are made by host/kvm/fennec-kvm.sh.
"""

import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import config
from vm import VMError

LABEL = "KVM"
OFF = "poweroff"  # virsh says "shut off"; one word for both hypervisors
SETUP = "sudo host/kvm/fennec-kvm.sh"
RUN_LIMIT = 420  # seconds from the VM's start until it is switched off, whatever it is doing


def unavailable():
    """Why this PC cannot use KVM, or None."""
    if not sys.platform.startswith("linux"):
        return "KVM needs a Linux PC"
    if not shutil.which("virsh"):
        return "KVM needs libvirt (virsh), which is not installed"
    if not os.path.exists("/dev/kvm"):
        return "KVM is off (/dev/kvm is missing): turn on virtualization (AMD-V or VT-x) in the BIOS"
    return None


def _virsh(*args, timeout=120):
    try:
        result = subprocess.run(["virsh", "-c", config.KVM_URI, *args], capture_output=True, encoding="utf-8",
                                errors="replace", timeout=timeout, env={**os.environ, "LC_ALL": "C"})
    except FileNotFoundError:
        raise VMError("virsh not found: install libvirt") from None
    except subprocess.TimeoutExpired:
        raise VMError(f"virsh {args[0]} took longer than {timeout} s") from None
    if result.returncode != 0:
        raise VMError(f"virsh {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def _xml(*args):
    try:
        return ET.fromstring(_virsh(*args))
    except ET.ParseError as error:
        raise VMError(f"virsh {args[0]} gave an unreadable answer: {error}") from None


def state():
    current = _virsh("domstate", config.KVM_NAME).strip()
    return OFF if current in ("shut off", "crashed") else current


def is_off():
    return state() == OFF


def snapshots():
    return [name for name in _virsh("snapshot-list", config.KVM_NAME, "--name").splitlines() if name.strip()]


def _wait_for(wanted, timeout=60):
    deadline = time.monotonic() + timeout
    while (current := state()) != wanted:
        if time.monotonic() > deadline:
            raise VMError(f"VM is '{current}' after {timeout} s, expected '{wanted}'")
        time.sleep(0.5)


def power_off():
    """Cut the power. Unsaved work in the VM is lost. Does nothing if it is off."""
    if state() != OFF:
        _virsh("destroy", config.KVM_NAME)  # libvirt's word for pulling the plug; it deletes nothing
        _wait_for(OFF)
    if re.search(r"^Managed save:\s+yes", _virsh("dominfo", config.KVM_NAME), re.MULTILINE):
        _virsh("managedsave-remove", config.KVM_NAME)


def restore(snapshot=config.SNAPSHOT):
    """Power off and go back to the snapshot. Everything done since is lost."""
    if snapshot not in snapshots():
        raise VMError(f"VM '{config.KVM_NAME}' has no snapshot named '{snapshot}'")
    power_off()
    _virsh("snapshot-revert", config.KVM_NAME, snapshot, timeout=300)
    current = state()
    if current != OFF:
        raise VMError(f"VM is '{current}' after the restore, expected '{OFF}'. "
                      "Take the snapshot while the VM is shut down.")


def start(headless=False):
    """Start the VM. Its window is virt-viewer, if installed; closing it does not stop the VM."""
    _virsh("start", config.KVM_NAME)
    _wait_for("running")
    viewer = shutil.which("virt-viewer")
    if not headless and viewer and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        try:
            subprocess.Popen([viewer, "-c", config.KVM_URI, config.KVM_NAME], start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass  # only the window is missing


def readiness(snapshot=config.SNAPSHOT):
    """Can an analysis start, and is the clean snapshot isolated? For the dashboard."""
    if snapshot not in snapshots():
        return {"ready": False, "state": state(), "problems": [
            f"The clean snapshot {snapshot} does not exist yet. Shut the VM down and run {SETUP} finish."]}
    problems = []  # any of them blocks a scan: a sample must never run in a VM that is not isolated
    if not re.search(r"^Active:\s+yes", _virsh("net-info", config.KVM_NETWORK), re.MULTILINE):
        problems.append(f"The VM's network is off. Run {SETUP} network, then restart Fennec.")
    if _xml("net-dumpxml", config.KVM_NETWORK).find("forward") is not None:
        problems.append("The VM's network is connected to the internet: samples could reach it.")
    # The VM's settings as kept in the snapshot: going back to it brings these back too.
    domain = _xml("snapshot-dumpxml", config.KVM_NAME, snapshot).find("domain")
    devices = domain.find("devices") if domain is not None else None
    if devices is None:
        problems.append("The snapshot does not say how the VM was set up, so its isolation could not be checked.")
        return {"ready": False, "state": state(), "problems": problems}
    for number, card in enumerate(devices.findall("interface"), 1):
        source = card.find("source")
        if card.get("type") != "network" or source is None or source.get("network") != config.KVM_NETWORK:
            problems.append(f"Network card {number} is on another network in the clean snapshot: "
                            f"samples could reach the internet. Run {SETUP} finish.")
    if any(d.get("device") == "cdrom" and d.find("source") is not None for d in devices.findall("disk")):
        problems.append("The setup CD is still in the clean snapshot: samples can read the agent's password from it. "
                        f"Run {SETUP} finish.")
    if any(c.get("type") == "usb" and c.get("model") != "none" for c in devices.findall("controller")):
        problems.append("A USB controller is on in the clean snapshot: more virtual hardware a sample could attack.")
    if devices.findall("filesystem"):
        problems.append("A folder of this PC is shared with the VM in the clean snapshot.")
    if any(c.get("type") == "spicevmc" for c in devices.findall("channel")):
        problems.append("The shared clipboard is on in the clean snapshot: samples could read what you copy.")
    return {"ready": not problems, "state": state(), "problems": problems}


def details():
    """Facts that identify the VM and the snapshot it runs from, for the report."""
    domain = _xml("dumpxml", config.KVM_NAME)
    current = created = None
    if snapshots():
        try:
            current = _virsh("snapshot-current", config.KVM_NAME, "--name").strip()
            stamp = _xml("snapshot-dumpxml", config.KVM_NAME, current).findtext("creationTime")
            created = datetime.fromtimestamp(int(stamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if stamp else None
        except VMError:
            current = None  # there are snapshots, but the VM is on none of them
    memory = domain.find("memory")
    kib = int(memory.text) if memory is not None and memory.get("unit", "KiB") == "KiB" else None
    cards = [(c.find("source").attrib if c.find("source") is not None else {}).get("network", c.get("type"))
             for c in domain.findall("devices/interface")]
    version = re.search(r"^Running hypervisor:\s*(.+)$", _virsh("version"), re.MULTILINE)
    return {
        "vm": config.KVM_NAME, "vm_uuid": domain.findtext("uuid"), "state": state(),
        "current_snapshot": current,
        # libvirt gives snapshots no UUID; the time it was made tells two of the same name apart.
        "current_snapshot_uuid": f"made {created}" if created else None,
        "memory_mb": str(kib // 1024) if kib else None, "cpus": domain.findtext("vcpu"),
        "networks": ", ".join(cards) or "none",
        "hypervisor": f"KVM ({version.group(1).strip()})" if version else "KVM",
    }
