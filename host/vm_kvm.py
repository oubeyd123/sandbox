"""Runs each analysis in its own throwaway KVM virtual machine, through libvirt's virsh.

Same functions as vm.py (VirtualBox), but there is no VM to restore: a sealed base disk never
changes, and every run gets an empty overlay on top of it, a job disc and a socket for the serial
port, all in one folder that is deleted afterwards. The VM is transient ("virsh create"), so
nothing of it stays defined either. Only VMs named sbx-<digits> are ever touched.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import config
import job_disc
from vm import VMError

LABEL = "KVM"
OFF = "poweroff"  # one word for both hypervisors
SETUP = "sudo host/kvm/fennec-kvm.sh"
RUN_LIMIT = 420  # seconds from the VM's start until it is switched off, whatever it is doing
AGENT_WAIT = 240  # seconds for Windows to start and its agent to say hello; must be below RUN_LIMIT
SNAPSHOT = config.KVM_BASE  # what a run starts from; the reports call it the snapshot
TEMPLATE = Path(__file__).parent / "kvm" / "run.xml"
OURS = re.compile(r"sbx-[0-9]+", re.ASCII)
KEEP_OFF = ("win10", "win10-lite")  # the user's own VMs: never touched, and off during a run
NESTED = [Path(f"/sys/module/kvm_{maker}/parameters/nested") for maker in ("intel", "amd")]
APPARMOR = Path("/sys/module/apparmor/parameters/enabled")

_run = None  # id of the run made by prepare_run(), as digits
_bad_base = None  # why the base must not be used: its content no longer has the recorded hash


def unavailable():
    """Why this PC cannot use KVM, or None."""
    if not sys.platform.startswith("linux"):
        return "KVM needs a Linux PC"
    if not shutil.which("virsh"):
        return "KVM needs libvirt (virsh), which is not installed"
    if not os.path.exists("/dev/kvm"):
        return "KVM is off (/dev/kvm is missing): turn on virtualization (AMD-V or VT-x) in the BIOS"
    return None


def _command(*args, timeout=120):
    name = " ".join(args[:1] if args[0] != "virsh" else (args[0], args[3]))
    try:
        result = subprocess.run(list(args), capture_output=True, encoding="utf-8", errors="replace",
                                timeout=timeout, env={**os.environ, "LC_ALL": "C"})
    except FileNotFoundError:
        raise VMError(f"{args[0]} not found: it is not installed") from None
    except subprocess.TimeoutExpired:
        raise VMError(f"{name} took longer than {timeout} s") from None
    if result.returncode != 0:
        raise VMError(f"{name} failed: {result.stderr.strip()}")
    return result.stdout


def _virsh(*args, timeout=120):
    return _command("virsh", "-c", config.KVM_URI, *args, timeout=timeout)


# The sealed base

def base_file():
    return config.SBX_ROOT / "base" / f"{SNAPSHOT}.qcow2"


def _runs():
    return config.SBX_ROOT / "runs"


def _base_facts():
    """What was recorded when the base was sealed. Unknown or missing keys are fine here."""
    try:
        facts = json.loads(base_file().with_suffix(".json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return facts if isinstance(facts, dict) else {}


def _number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _base_problem():
    """Why no run may start from the base, or None. Quick: size and time, not the whole content."""
    if _bad_base:
        return _bad_base
    path, facts = base_file(), _base_facts()
    try:
        found = path.stat()
    except OSError:
        return f"The sealed base disk {path} does not exist yet. Run {SETUP} seal."
    if not re.fullmatch(r"[0-9a-f]{64}", str(facts.get("sha256")).lower()):
        return f"The hash of the base disk is not known ({path.with_suffix('.json')}). Run {SETUP} seal."
    if (found.st_size, found.st_mtime_ns) != (_number(facts.get("size")), _number(facts.get("mtime_ns"))):
        return "The base disk has changed since it was sealed (size or time). No scan can start from it."
    if found.st_mode & 0o222:
        return f"The base disk is writable. It must be read-only: sudo chmod 0444 {path}"
    return None


def verify_base():
    """Read the whole base and compare its hash; takes a while. Returns the hash or raises VMError.

    Before and after a batch of scans. A mismatch blocks every run until this succeeds again.
    """
    global _bad_base
    _bad_base = None
    problem = _base_problem()
    if problem:
        raise VMError(problem)
    try:
        with open(base_file(), "rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
    except OSError as error:
        raise VMError(f"The base disk could not be read: {error}") from None
    if digest != str(_base_facts().get("sha256")).lower():
        _bad_base = "The content of the base disk no longer has the hash it was sealed with. No scan can start from it."
        raise VMError(_bad_base)
    return digest


# State and power

def _active():
    return [name.strip() for name in _virsh("list", "--name").splitlines() if name.strip()]


def _ours():
    return [name for name in _active() if OURS.fullmatch(name)]


def state():
    names = _ours()
    if not names:
        return OFF  # a transient VM that is off no longer exists
    try:
        return _virsh("domstate", names[0]).strip()
    except VMError:
        if names[0] in _ours():
            raise
        return OFF  # it ended between the two questions


def is_off():
    return not _ours()


def power_off():
    """Cut the power of every sandbox VM. Does nothing if none is on."""
    for name in _ours():
        try:
            _virsh("destroy", name)  # libvirt's word for pulling the plug
        except VMError:
            if name in _ours():
                raise
    deadline = time.monotonic() + 60
    while names := _ours():
        if time.monotonic() > deadline:
            raise VMError(f"{', '.join(names)} is still on after 60 s")
        time.sleep(0.5)


def snapshots():
    return [SNAPSHOT] if base_file().exists() and _base_facts() else []


def restore(snapshot=None):
    """Remove every trace of earlier runs and check that the base is unchanged."""
    global _run
    if snapshot not in (None, SNAPSHOT):
        raise VMError(f"KVM has no base disk named '{snapshot}'")
    power_off()
    _run = None
    if _runs().is_dir():
        for folder in _runs().iterdir():
            if re.fullmatch(r"[0-9]+", folder.name, re.ASCII) and folder.is_dir() and not folder.is_symlink():
                try:
                    shutil.rmtree(folder)  # works on files libvirt gave to another account: the folder is ours
                except OSError as error:
                    raise VMError(f"The folder of an earlier run could not be deleted: {error}") from None
    problem = _base_problem()
    if problem:
        raise VMError(problem)


# One run

def prepare_run(analysis):
    """Make the run's folder, overlay and job disc. Returns the socket path to listen on before start()."""
    global _run
    run_id = str(int(analysis["id"]))
    folder = _runs() / run_id
    try:
        folder.mkdir()
        folder.chmod(0o711)  # QEMU's account may open files in it by name, not list it
    except OSError as error:
        raise VMError(f"The run's folder could not be made: {error}") from None
    overlay = folder / "overlay.qcow2"
    # -F: guessing the format of the base could let a hostile disk point at files of this PC.
    _command("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base_file()), str(overlay))
    job_disc.build(analysis, folder / "job.iso")
    try:
        overlay.chmod(0o600)  # libvirt gives both files to QEMU's account while the VM runs
        (folder / "job.iso").chmod(0o444)
    except OSError as error:
        raise VMError(f"The run's files could not be prepared: {error}") from None
    _run = run_id
    return folder / "events.sock"


def _template():
    try:
        return ET.parse(TEMPLATE).getroot()
    except (OSError, ET.ParseError) as error:
        raise VMError(f"The VM definition {TEMPLATE} cannot be read: {error}") from None


def definition(run_id):
    """The VM of one run, from kvm/run.xml."""
    if not re.fullmatch(r"[0-9]+", run_id, re.ASCII):
        raise VMError("A run id must be digits")
    domain, folder = _template(), _runs() / run_id
    domain.find("name").text = f"sbx-{run_id}"
    disk = domain.find("devices/disk[@device='disk']")
    disk.find("source").set("file", str(folder / "overlay.qcow2"))
    disk.find("backingStore/source").set("file", str(base_file()))
    domain.find("devices/disk[@device='cdrom']/source").set("file", str(folder / "job.iso"))
    domain.find("devices/serial/source").set("path", str(folder / "events.sock"))
    if NESTED[1].exists():
        domain.find("cpu/feature[@name='vmx']").set("name", "svm")
    return domain


def forbidden(domain):
    """What a VM definition has that a sandbox must not have, as sentences. Anything not listed is refused."""
    found = []
    if set(domain.keys()) != {"type"} or domain.get("type") != "kvm":
        found.append("extra settings on the domain")
    allowed = {"name", "memory", "currentMemory", "vcpu", "os", "features", "cpu", "clock", "on_poweroff",
               "on_reboot", "on_crash", "pm", "devices", "seclabel"}
    found += [f"<{node.tag}>" for node in domain if node.tag not in allowed]
    if domain.find("features/hyperv/syndbg") is not None:
        found.append("hv-syndbg")
    if domain.findtext("on_reboot") != "destroy":
        found.append("a restart that does not end the run")
    if domain.find("seclabel[@model='apparmor']") is None:
        found.append("no AppArmor label")
    off = [f.get("name") for f in domain.findall("cpu/feature") if f.get("policy") == "disable"]
    if not {"vmx", "svm"} & set(off):
        found.append("nested virtualization")
    devices = domain.find("devices")
    if devices is None:
        return found + ["no devices"]
    checks = {
        "emulator": lambda d: True,
        "disk": lambda d: d.get("type") == "file" and d.get("device") in ("disk", "cdrom")
        and d.find("target").get("bus") == "sata" and d.find("driver").get("type") in ("qcow2", "raw"),
        "controller": lambda d: d.get("type") == "usb" and d.get("model") == "none",
        "serial": lambda d: d.get("type") == "unix" and d.find("source").get("mode") == "connect"
        and d.find("target").get("type") == "isa-serial",
        "input": lambda d: d.get("bus") == "ps2",
        "graphics": lambda d: d.get("type") == "vnc" and [n.get("type") for n in d] == ["none"]
        and not {"port", "autoport", "listen", "socket"} & set(d.keys()),
        "audio": lambda d: d.get("type") == "none",
        "video": lambda d: d.find("model").get("type") == "vga",
        "memballoon": lambda d: d.get("model") == "none",
    }
    for device in devices:
        try:
            fine = device.tag in checks and checks[device.tag](device)
        except AttributeError:  # a part that must be there is missing
            fine = False
        if not fine:
            model = device.find("model")
            kind = device.get("model") or (model.get("type") if model is not None else None) or device.get("type") or ""
            found.append(f"<{device.tag}> {kind}".strip())
    if sorted(d.get("device", "") for d in devices.findall("disk")) != ["cdrom", "disk"]:
        found.append("not exactly one disk and one CD drive")
    # These devices are added by default when the definition does not switch them off.
    found += [f"the default {tag}" for tag in ("controller", "memballoon", "audio") if devices.find(tag) is None]
    return found


def start(headless=False):
    """Start the VM of prepare_run(). Its window is virt-viewer; closing it does not stop the VM."""
    if not _run:
        raise VMError("The run was not prepared")
    domain = definition(_run)
    problems = forbidden(domain)
    if problems:
        raise VMError(f"The VM definition has forbidden parts: {', '.join(problems)}")
    name, file = f"sbx-{_run}", _runs() / _run / "domain.xml"
    try:
        file.write_bytes(ET.tostring(domain, encoding="utf-8"))
    except OSError as error:
        raise VMError(f"The VM definition could not be written: {error}") from None
    _virsh("create", str(file))
    viewer = shutil.which("virt-viewer")
    if not headless and viewer and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        try:
            subprocess.Popen([viewer, "-c", config.KVM_URI, "--attach", name], start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass  # only the window is missing


# For the dashboard and the report

def _read(path):
    try:
        return path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None


def readiness(snapshot=None):
    """Can an analysis start? Any problem blocks it: a sample must never run in a VM that is not isolated.

    snapshot: ignored; the dashboard passes VirtualBox's, and KVM has one base.
    """
    problems = [p for p in [_base_problem()] if p]
    runs = _runs()
    if not runs.is_dir() or not os.access(runs, os.W_OK | os.X_OK):
        problems.append(f"The folder {runs} does not exist or is not yours. Run {SETUP} seal.")
    elif not runs.stat().st_mode & 0o001:
        problems.append(f"QEMU's account cannot enter {runs}: chmod 0711 {runs}")
    found = forbidden(_template())
    if found:
        problems.append(f"The VM definition kvm/run.xml has forbidden parts: {', '.join(found)}.")
    on = [name for name in _active() if name in KEEP_OFF]
    if on:
        problems.append(f"Shut down {' and '.join(on)} first: it must be off while a sample runs.")
    nested = [value for value in map(_read, NESTED) if value is not None]
    if not nested or any(value not in ("N", "0") for value in nested):
        problems.append("Nested virtualization is on, or could not be checked. It must be off on this PC.")
    if _read(APPARMOR) != "Y":
        problems.append("AppArmor is not active on this PC, so QEMU would not be confined.")
    problems += [f"{tool} is not installed." for tool in ("qemu-img", "xorriso") if not shutil.which(tool)]
    return {"ready": not problems, "state": state(), "problems": problems}


def details():
    """Facts that identify the VM and the base it runs from, for the report."""
    facts, domain = _base_facts(), _template()
    memory = domain.find("memory")
    scale = {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024}.get(memory.get("unit", "KiB"))
    version = re.search(r"^Running hypervisor:\s*(.+)$", _virsh("version"), re.MULTILINE)
    known = {f"base_{key}": facts[key] for key in ("windows_build", "variant", "defender", "sealed_at", "tools")
             if facts.get(key) is not None}
    return {
        "vm": f"sbx-{_run}" if _run else "sbx", "vm_uuid": None, "state": state(),
        "current_snapshot": SNAPSHOT if snapshots() else None,
        "current_snapshot_uuid": facts.get("sha256"),
        "memory_mb": str(int(float(memory.text) * scale)) if scale else None, "cpus": domain.findtext("vcpu"),
        "networks": "none",
        "hypervisor": f"KVM ({version.group(1).strip()})" if version else "KVM", **known,
    }
