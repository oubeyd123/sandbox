"""Tests for the KVM choice against a fake virsh. No real VM, and no Linux, is needed."""

import re
import shutil
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import config
import fakenet
import vm
import vm_kvm
import vms
from test_scan import ScanCase, SlowVM

SCRIPT = Path(__file__).parent / "kvm" / "fennec-kvm.sh"
CARD = "<interface type='network'><source network='fennec'/></interface>"
SAFE = CARD + "<disk device='cdrom'><target dev='sdb'/></disk><controller type='usb' model='none'/>"


class FakeVirsh:
    def __init__(self, state="shut off", snapshots=("ReadyForAnalysis",), devices=SAFE):
        self.state, self.snapshots, self.devices = state, snapshots, devices
        self.saved, self.active, self.forward, self.current = False, True, "", "ReadyForAnalysis"
        self.state_after_revert = "shut off"
        self.calls = []

    def domain(self):
        return (f"<domain><uuid>u-1</uuid><memory unit='KiB'>4194304</memory><vcpu>4</vcpu>"
                f"<devices>{self.devices}</devices></domain>")

    def run(self, command, **options):
        assert command[:3] == ["virsh", "-c", "qemu:///system"] and options["env"]["LC_ALL"] == "C"
        name, args = command[3], command[4:]
        answers = {
            "domstate": lambda: self.state + "\n\n",
            "dominfo": lambda: f"Name:           x\nManaged save:   {'yes' if self.saved else 'no'}\n",
            "snapshot-list": lambda: "\n".join(self.snapshots) + "\n\n",
            "snapshot-current": lambda: self.current + "\n",
            "snapshot-dumpxml": lambda: f"<domainsnapshot><creationTime>1766700000</creationTime>{self.domain()}</domainsnapshot>",
            "dumpxml": self.domain,
            "net-info": lambda: f"Name: fennec\nActive:         {'yes' if self.active else 'no'}\n",
            "net-dumpxml": lambda: f"<network>{self.forward}</network>",
            "version": lambda: "Using API: QEMU 10.0.0\nRunning hypervisor: QEMU 8.2.2\n",
        }
        if name in answers:
            return subprocess.CompletedProcess([], 0, answers[name](), "")
        self.calls.append(name)
        if name == "destroy":
            self.state = "shut off"
        elif name == "managedsave-remove":
            self.saved = False
        elif name == "snapshot-revert":
            self.state = self.state_after_revert
        elif name == "start":
            self.state = "running"
        else:
            return subprocess.CompletedProcess([], 1, "", f"error: unknown command {name}")
        return subprocess.CompletedProcess([], 0, "", "")


class KvmTest(unittest.TestCase):
    def use(self, fake):
        for patch in (mock.patch("vm_kvm.subprocess.run", fake.run), mock.patch("vm_kvm.time.sleep"),
                      mock.patch("vm_kvm.shutil.which", return_value=None)):
            patch.start()
            self.addCleanup(patch.stop)
        return fake

    def test_same_functions_as_virtualbox(self):
        for name in ("LABEL", "unavailable", "state", "snapshots", "power_off", "restore", "start", "readiness", "details"):
            self.assertTrue(hasattr(vm, name) and hasattr(vm_kvm, name), name)

    def test_cycles(self):
        fake = self.use(FakeVirsh())
        for _ in range(3):
            vm_kvm.restore()
            vm_kvm.start()
            self.assertEqual(vm_kvm.state(), "running")
            vm_kvm.power_off()
            self.assertEqual(vm_kvm.state(), "poweroff")
        self.assertEqual(fake.calls, ["snapshot-revert", "start", "destroy"] * 3)

    def test_restore_drops_a_saved_state(self):
        fake = self.use(FakeVirsh())
        fake.saved = True
        vm_kvm.restore()
        self.assertEqual(fake.calls, ["managedsave-remove", "snapshot-revert"])

    def test_missing_snapshot_leaves_a_running_vm_alone(self):
        fake = self.use(FakeVirsh("running", ()))
        with self.assertRaisesRegex(vm.VMError, "no snapshot"):
            vm_kvm.restore()
        self.assertEqual((fake.state, fake.calls), ("running", []))

    def test_restore_rejects_a_snapshot_of_a_running_vm(self):
        self.use(FakeVirsh()).state_after_revert = "running"
        with self.assertRaisesRegex(vm.VMError, "shut down"):
            vm_kvm.restore()

    def test_details_for_the_report(self):
        self.use(FakeVirsh())
        facts = vm_kvm.details()
        self.assertEqual((facts["current_snapshot"], facts["memory_mb"], facts["cpus"], facts["networks"], facts["hypervisor"]),
                         ("ReadyForAnalysis", "4096", "4", "fennec", "KVM (QEMU 8.2.2)"))
        self.assertRegex(facts["current_snapshot_uuid"], r"^made 2025-12-2\dT")

    def test_readiness(self):
        fake = self.use(FakeVirsh())
        self.assertEqual(vm_kvm.readiness(), {"ready": True, "state": "poweroff", "problems": []})
        fake.devices = ("<interface type='network'><source network='default'/></interface><interface type='user'/>"
                        "<disk device='cdrom'><source file='/x/fennec-setup.iso'/></disk>"
                        "<controller type='usb' model='qemu-xhci'/><filesystem/><channel type='spicevmc'/>")
        self.assertEqual(len(vm_kvm.readiness()["problems"]), 6)
        fake.devices, fake.active, fake.forward = SAFE, False, "<forward mode='nat'/>"
        result = vm_kvm.readiness()
        self.assertEqual((result["ready"], len(result["problems"])), (False, 2))
        fake.snapshots = ()
        self.assertFalse(vm_kvm.readiness()["ready"])

    def test_only_on_linux(self):
        with mock.patch("vm_kvm.sys.platform", "win32"):
            self.assertIn("Linux", vm_kvm.unavailable())

    def test_default(self):
        with mock.patch.object(vm, "unavailable", return_value="no"), mock.patch.object(vm_kvm, "unavailable", return_value=None):
            self.assertEqual(vms.default(), "kvm")
        with mock.patch.object(vm, "unavailable", return_value=None):
            self.assertEqual(vms.default(), "virtualbox")


class ChoiceTest(ScanCase):
    def setUp(self):
        super().setUp()
        self.reason = None
        patch = mock.patch.object(vm_kvm, "unavailable", lambda: self.reason)
        patch.start()
        self.addCleanup(patch.stop)

    def post(self, choice):
        return self.dash.post("/api/scans", params={"name": "s.exe", "vm": choice}, content=b"MZ" + bytes(200))

    def test_choices_are_listed(self):
        self.reason = "KVM needs a Linux PC"
        listed = self.dash.get("/api/vms").json()
        self.assertEqual(listed["current"], "virtualbox")
        self.assertEqual([(c["id"], c["label"]) for c in listed["choices"]], [("virtualbox", "VirtualBox"), ("kvm", "KVM")])
        self.assertEqual(listed["choices"][1]["unavailable"], self.reason)

    def test_unusable_or_unknown_choice_is_refused(self):
        self.reason = "KVM needs a Linux PC"
        self.assertEqual(self.post("kvm").status_code, 409)
        self.assertEqual(self.post("os").status_code, 400)
        self.assertFalse(self.scanner.busy)
        self.assertIs(self.scanner.orchestrator.vm, vm)

    def test_scan_runs_on_the_chosen_one(self):
        self.scanner.orchestrator.use_vm = True
        machine = SlowVM()
        machine.go.set()
        with mock.patch.dict(vms.ALL, kvm=machine):
            machine.LABEL, machine.unavailable = "KVM", lambda: None
            analysis_id = self.post("kvm").json()["id"]
            self.assertIs(self.scanner.orchestrator.vm, machine)
            self.take_task(analysis_id)
            self.assertEqual(self.dash.get("/api/vms").json()["current"], "kvm")


class ScriptTest(unittest.TestCase):
    """The parts of fennec-kvm.sh that can be checked without Linux."""

    def setUp(self):
        self.text = SCRIPT.read_bytes().decode("utf-8")

    def test_same_names_as_the_host(self):
        self.assertNotIn("\r", self.text)  # bash refuses Windows line ends
        for line in (f"VM={config.KVM_NAME} ", f"NET={config.KVM_NETWORK}\n", f"SNAPSHOT={config.SNAPSHOT}\n",
                     f"HOST_IP={config.AGENT_API_HOST}\n"):
            self.assertIn(line, self.text)

    def test_firewall_opens_exactly_the_ports_in_use(self):
        ports = {int(p) for p in re.search(r'OPEN_TCP="(.*)"', self.text).group(1).split(",")}
        harden = (SCRIPT.parent.parent / "harden-pc.ps1").read_text(encoding="utf-8")
        for port in ports:
            self.assertRegex(harden, rf"\b{port}\b")
        self.assertEqual(ports, {fakenet.HTTP_PORT, fakenet.HTTPS_PORT, config.AGENT_API_PORT, *fakenet.OTHER_PORTS})

    def test_vm_xml(self):
        bash = r"C:\Program Files\Git\bin\bash.exe" if Path(r"C:\Program Files\Git\bin\bash.exe").exists() else shutil.which("bash")
        if not bash:
            self.skipTest("no bash")
        made = subprocess.run([bash, "-c", 'source "$1"; domain_xml "/a b/it\'s & <x>.iso"', "test", SCRIPT.as_posix()],
                              capture_output=True, encoding="utf-8", timeout=60)
        self.assertEqual(made.returncode, 0, made.stderr)
        domain = ET.fromstring(made.stdout)
        self.assertEqual(domain.find("devices/disk[@device='cdrom']/source").get("file"), "/a b/it's & <x>.iso")
        self.assertRegex(domain.find("devices/interface/mac").get("address"), r"^00:1b:21(:[0-9a-f]{2}){3}$")
        self.assertEqual(domain.find("devices/interface/source").get("network"), config.KVM_NETWORK)
        self.assertEqual(domain.find("devices/controller[@type='usb']").get("model"), "none")
        self.assertRegex(domain.findtext("sysinfo/system/entry[@name='serial']"), r"^[A-Z0-9]{7}$")
        self.assertNotIn("fennec", " ".join(e.text or "" for e in domain.iter("entry")).lower())


if __name__ == "__main__":
    unittest.main()
