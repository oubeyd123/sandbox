"""Tests for the KVM choice against a fake virsh. No real VM, and no Linux, is needed."""

import asyncio
import hashlib
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import config
import event_schema
import fakenet
import live
import main
import orchestrator
import power
import vm
import vm_kvm
import vms
from db import Database
from test_engine import END, START, EngineCase
from test_scan import ScanCase, SlowVM, ev

SCRIPT = Path(__file__).parent / "kvm" / "fennec-kvm.sh"
VERSION = "Using API: QEMU 12.0.0\nRunning hypervisor: QEMU 10.2.1\n"


class FakeVirsh:
    """Answers virsh; qemu-img and xorriso are the real programs unless a test says otherwise."""

    def __init__(self, *names):
        self.names, self.calls, self.commands, self.created = list(names), [], [], None
        self.real, self.fails = subprocess.run, None

    def run(self, command, **options):
        self.commands.append(command)
        if command[0] != "virsh":
            return self.real(command, **options)
        assert command[:3] == ["virsh", "-c", "qemu:///system"] and options["env"]["LC_ALL"] == "C"
        name, args = command[3], command[4:]
        done = lambda text="": subprocess.CompletedProcess([], 0, text, "")
        if name == "list":
            assert args == ["--name"]
            return done("\n".join(self.names) + "\n\n")
        if name == "version":
            return done(VERSION)
        if name == "domstate" and args[0] in self.names:
            return done("running\n\n")
        self.calls.append((name, *args))
        if name == self.fails:
            return subprocess.CompletedProcess([], 1, "", "error: refused")
        if name == "destroy" and args[0] in self.names:
            self.names.remove(args[0])
            return done()
        if name == "create":
            self.created = ET.parse(args[0]).getroot()
            self.names.append(self.created.findtext("name"))
            return done()
        return subprocess.CompletedProcess([], 1, "", f"error: {name} {args}")


@unittest.skipUnless(sys.platform.startswith("linux"), "KVM runs on Linux only")
class KvmCase(unittest.TestCase):
    """A sealed base and a runs folder in a temporary place, and a virsh that touches nothing."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "base").mkdir()
        (self.root / "runs").mkdir()
        (self.root / "runs").chmod(0o711)
        for name, text in (("nested", "N\n"), ("apparmor", "Y\n")):
            (self.root / name).write_text(text)
        self.base = self.root / "base" / "win10-lite-v1.qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(self.base), "8M"], check=True)
        self.base.chmod(0o444)
        self.seal()
        self.virsh = FakeVirsh()
        for patch in (mock.patch.object(config, "SBX_ROOT", self.root), mock.patch.object(config, "DATA", self.root / "data"),
                      mock.patch("vm_kvm.subprocess.run", self.virsh.run),
                      mock.patch.object(vm_kvm, "NESTED", [self.root / "nested", self.root / "none"]),
                      mock.patch.object(vm_kvm, "APPARMOR", self.root / "apparmor"),
                      mock.patch.object(vm_kvm, "_run", None), mock.patch.object(vm_kvm, "_bad_base", None)):
            patch.start()
            self.addCleanup(patch.stop)

    def seal(self, **change):
        found = self.base.stat()
        facts = {"name": "win10-lite-v1", "sha256": hashlib.sha256(self.base.read_bytes()).hexdigest(),
                 "size": found.st_size, "mtime_ns": found.st_mtime_ns, "windows_build": "19045.6456",
                 "tools": {"sysmon": "15"}, "something_new": [1], **change}
        self.base.with_suffix(".json").write_text(json.dumps(facts))

    def analysis(self, analysis_id=42, content=b"MZ not a program", **change):
        sample = self.root / "kept.bin"
        sample.write_bytes(content)
        return {"id": analysis_id, "file_name": "unknown.exe", "sha256": hashlib.sha256(content).hexdigest(),
                "timeout_s": 120, "test_folder": "C:\\TestData", "as_admin": 0, "sample_file": str(sample), **change}

    def problems(self):
        result = vm_kvm.readiness("ReadyForAnalysis")
        self.assertEqual(result["ready"], not result["problems"])
        return " ".join(result["problems"])


class KvmTest(KvmCase):
    def test_same_functions_as_virtualbox(self):
        for name in ("LABEL", "unavailable", "state", "snapshots", "power_off", "restore", "start", "readiness", "details"):
            self.assertTrue(hasattr(vm, name) and hasattr(vm_kvm, name), name)
        self.assertLess(vm_kvm.AGENT_WAIT, vm_kvm.RUN_LIMIT)

    def test_cycles(self):
        for run in (7, 8):
            vm_kvm.restore("win10-lite-v1")
            self.assertEqual(vm_kvm.prepare_run(self.analysis(run)), self.root / "runs" / str(run) / "events.sock")
            vm_kvm.start(headless=True)
            self.assertEqual((vm_kvm.state(), vm_kvm.is_off(), vm_kvm.details()["vm"]), ("running", False, f"sbx-{run}"))
            vm_kvm.power_off()
            self.assertEqual((vm_kvm.state(), vm_kvm.is_off()), ("poweroff", True))
        vm_kvm.restore()
        self.assertEqual(list((self.root / "runs").iterdir()), [])
        self.assertEqual([c[0] for c in self.virsh.calls], ["create", "destroy"] * 2)

    def test_files_of_a_run(self):
        folder = vm_kvm.prepare_run(self.analysis()).parent
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["job.iso", "overlay.qcow2"])
        self.assertEqual(folder.stat().st_mode & 0o777, 0o711)
        command = next(c for c in self.virsh.commands if c[0] == "qemu-img")
        self.assertEqual(command[command.index("-F") + 1], "qcow2")
        info = json.loads(subprocess.run(["qemu-img", "info", "--output=json", str(folder / "overlay.qcow2")],
                                         capture_output=True, check=True).stdout)
        self.assertEqual((info["backing-filename"], info["backing-filename-format"]), (str(self.base), "qcow2"))

    def test_definition(self):
        vm_kvm.prepare_run(self.analysis())
        vm_kvm.start(headless=True)
        domain, folder = self.virsh.created, self.root / "runs" / "42"
        self.assertEqual(domain.findtext("name"), "sbx-42")
        self.assertEqual([s.get("file") for s in domain.iter("source") if s.get("file")],
                         [str(folder / "overlay.qcow2"), str(self.base), str(folder / "job.iso")])
        self.assertEqual(domain.find("devices/serial/source").attrib, {"mode": "connect", "path": str(folder / "events.sock")})
        self.assertEqual(domain.find("devices/disk/backingStore/source/seclabel").attrib, {"model": "dac", "relabel": "no"})
        self.assertEqual(domain.findtext("on_reboot"), "destroy")
        self.assertNotIn("RUN_ID", ET.tostring(domain, encoding="unicode"))
        for bad in ("", "a", "4 2", "../1", "\u0664"):
            with self.assertRaises(vm.VMError):
                vm_kvm.definition(bad)
        if shutil.which("virt-xml-validate"):
            checked = self.virsh.real(["virt-xml-validate", str(folder / "domain.xml"), "domain"], capture_output=True)
            self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_window(self):
        vm_kvm.prepare_run(self.analysis())
        with mock.patch.dict("os.environ", {"DISPLAY": ":0"}), mock.patch("vm_kvm.shutil.which", return_value="/x/virt-viewer"), \
                mock.patch("vm_kvm.subprocess.Popen") as opened:
            vm_kvm.start()
        self.assertEqual(opened.call_args.args[0],
                         ["/x/virt-viewer", "-c", "qemu:///system", "--attach", "sbx-42"])

    def test_only_numbered_vms_and_folders_are_removed(self):
        others = ["sbx-setup", "sbx-check", "win10-lite", "sbx-1a", "xsbx-1", "sbx-"]
        self.virsh.names = [*others, "sbx-12", "sbx-3"]
        for name in ("12", "setup", "12a"):
            (self.root / "runs" / name).mkdir()
            (self.root / "runs" / name / "overlay.qcow2").touch()
        (self.root / "elsewhere").mkdir()
        (self.root / "runs" / "77").symlink_to(self.root / "elsewhere")
        vm_kvm.restore()
        self.assertEqual(self.virsh.names, others)
        self.assertEqual(self.virsh.calls, [("destroy", "sbx-12"), ("destroy", "sbx-3")])
        self.assertEqual(sorted(p.name for p in (self.root / "runs").iterdir()), ["12a", "77", "setup"])
        self.assertTrue((self.root / "elsewhere").is_dir())

    def test_vm_that_ends_by_itself_is_off_and_not_an_error(self):
        self.virsh.names = ["sbx-5"]
        with mock.patch.object(vm_kvm, "_virsh", side_effect=["sbx-5\n", vm.VMError("no domain"), "\n"]):
            self.assertEqual(vm_kvm.state(), "poweroff")

    def test_vm_that_cannot_be_switched_off_is_an_error(self):
        self.virsh.names, self.virsh.fails = ["sbx-5"], "destroy"
        with self.assertRaisesRegex(vm.VMError, "refused"):
            vm_kvm.restore()

    def test_start_needs_a_prepared_run(self):
        with self.assertRaises(vm.VMError):
            vm_kvm.start()
        self.assertEqual(self.virsh.calls, [])

    def test_details_for_the_report(self):
        facts = vm_kvm.details()
        self.assertEqual((facts["current_snapshot"], facts["memory_mb"], facts["cpus"], facts["networks"], facts["hypervisor"]),
                         ("win10-lite-v1", "2048", "1", "none", "KVM (QEMU 10.2.1)"))
        self.assertEqual(facts["current_snapshot_uuid"], hashlib.sha256(self.base.read_bytes()).hexdigest())
        self.assertEqual(facts["base_windows_build"], "19045.6456")

    def test_ready(self):
        self.assertEqual(vm_kvm.readiness(), {"ready": True, "state": "poweroff", "problems": []})

    def test_changed_or_unknown_base_blocks(self):
        for change in ({"size": 1}, {"mtime_ns": 1}, {"mtime_ns": None}, {"sha256": None}, {"sha256": "x"}, {"size": "many"}):
            self.seal(**change)
            self.assertIn("base disk", self.problems(), change)
            with self.assertRaises(vm.VMError):
                vm_kvm.restore()
        for text in ("", "[]", "{", "{}"):
            self.base.with_suffix(".json").write_text(text)
            self.assertIn("hash", self.problems())
            self.assertIsNone(vm_kvm.details()["current_snapshot_uuid"])
        self.seal()
        self.assertEqual(self.problems(), "")
        self.base.chmod(0o644)
        self.assertIn("writable", self.problems())
        self.base.unlink()
        self.assertIn("does not exist", self.problems())
        self.assertEqual(vm_kvm.snapshots(), [])

    def test_whole_base_is_hashed_on_request(self):
        self.assertEqual(vm_kvm.verify_base(), hashlib.sha256(self.base.read_bytes()).hexdigest())
        self.seal(sha256="ab" * 32)  # same size and time, other content
        self.assertEqual(self.problems(), "")
        with self.assertRaisesRegex(vm.VMError, "hash"):
            vm_kvm.verify_base()
        self.assertIn("hash", self.problems())  # and every run is blocked from now on
        with self.assertRaises(vm.VMError):
            vm_kvm.restore()
        self.seal()
        vm_kvm.verify_base()
        self.assertEqual(self.problems(), "")

    def test_host_that_is_not_safe_blocks(self):
        for name in ("win10", "win10-lite"):
            self.virsh.names = [name]
            self.assertIn(name, self.problems())
        self.virsh.names = ["other"]
        self.assertEqual(self.problems(), "")
        (self.root / "nested").write_text("Y\n")
        self.assertIn("Nested", self.problems())
        (self.root / "nested").unlink()
        self.assertIn("Nested", self.problems())  # not knowing is not safe
        (self.root / "nested").write_text("0\n")
        (self.root / "apparmor").write_text("N\n")
        self.assertIn("AppArmor", self.problems())
        (self.root / "apparmor").write_text("Y\n")
        with mock.patch("vm_kvm.shutil.which", return_value=None):
            self.assertIn("xorriso", self.problems())
        (self.root / "runs").rmdir()
        self.assertIn("runs", self.problems())

    def test_forbidden_devices_block(self):
        template = vm_kvm.TEMPLATE.read_text(encoding="utf-8")
        devices = ["<interface type='network'><source network='default'/></interface>", "<sound model='ich9'/>",
                   "<channel type='unix'/>", "<filesystem/>", "<hostdev/>", "<redirdev/>", "<rng model='virtio'/>", "<tpm/>",
                   "<controller type='usb' model='qemu-xhci'/>", "<controller type='virtio-serial'/>",
                   "<disk type='file' device='disk'><driver type='qcow2'/><target bus='virtio'/></disk>",
                   "<video><model type='qxl'/></video>", "<graphics type='spice'/>", "<memballoon model='virtio'/>"]
        changes = [("</devices>", device + "</devices>") for device in devices]
        changes += [("<memballoon model='none'/>", ""), ("<on_reboot>destroy", "<on_reboot>restart"),
                    ("<avic state='on'/>", "<syndbg state='on'/>"), ("policy='disable' name='vmx'", "policy='require' name='vmx'"),
                    ("<listen type='none'/>", "<listen type='address' address='0.0.0.0'/>")]
        for old, new in changes:
            self.assertIn(old, template)
            file = self.root / "bad.xml"
            file.write_text(template.replace(old, new), encoding="utf-8")
            with self.subTest(new), mock.patch.object(vm_kvm, "TEMPLATE", file):
                self.assertIn("forbidden", self.problems())
                vm_kvm.restore()
                vm_kvm.prepare_run(self.analysis())
                with self.assertRaisesRegex(vm.VMError, "forbidden"):
                    vm_kvm.start(headless=True)
        self.assertEqual(self.virsh.calls, [])

    def test_only_on_linux(self):
        with mock.patch("vm_kvm.sys.platform", "win32"):
            self.assertIn("Linux", vm_kvm.unavailable())

    def test_default(self):
        with mock.patch.object(vm, "unavailable", return_value="no"), mock.patch.object(vm_kvm, "unavailable", return_value=None):
            self.assertEqual(vms.default(), "kvm")
        with mock.patch.object(vm, "unavailable", return_value=None):
            self.assertEqual(vms.default(), "virtualbox")

    def test_virtualbox_needs_the_agent_api(self):
        with mock.patch.object(vm, "unavailable", return_value=None), mock.patch.object(vm_kvm, "unavailable", return_value=None):
            self.assertEqual([c["unavailable"] for c in vms.choices()], [None, None])
            self.assertEqual([c["unavailable"] for c in vms.choices(False)], [vms.NEEDS_AGENT_API, None])


class JobDiscTest(KvmCase):
    def extract(self, analysis):
        vm_kvm.restore()
        disc = vm_kvm.prepare_run(analysis).parent / "job.iso"
        out = Path(tempfile.mkdtemp(dir=self.root))
        read = lambda *args: subprocess.run(["xorriso", "-indev", str(disc), *args], capture_output=True, text=True, check=True)
        read("-osirrox", "on", "-extract", "/", str(out / "disc"))
        self.assertRegex(read("-pvd_info").stdout, r"Volume Id\s*: SBXJOB\n")
        return out / "disc"

    def test_contents(self):
        content = bytes(range(256)) * 50
        folder = self.extract(self.analysis(content=content))
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["job.json", "sample.bin"])
        self.assertEqual((folder / "sample.bin").read_bytes(), content)
        self.assertEqual(json.loads((folder / "job.json").read_text(encoding="utf-8")), {
            "v": 1, "run": "42", "sample_file": "sample.bin", "sample_name": "unknown.exe",
            "sha256": hashlib.sha256(content).hexdigest(), "timeout": 120, "test_folder": "C:\\TestData",
            "as_admin": False, "test_outside": False})

    def test_name_is_only_text_and_flags_are_passed(self):
        folder = self.extract(self.analysis(file_name="../../a\udc80;$(x).exe", as_admin=1, test_outside=True))
        made = json.loads((folder / "job.json").read_text(encoding="utf-8"))
        self.assertEqual((made["sample_name"], made["as_admin"], made["test_outside"]), ("../../a\udc80;$(x).exe", True, True))
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["job.json", "sample.bin"])

    def test_changed_sample_is_refused(self):
        with self.assertRaisesRegex(vm.VMError, "changed"):
            vm_kvm.prepare_run(self.analysis(sha256="00" * 32))


class SerialRunTest(KvmCase):
    """Whole runs through the real vm_kvm module, with a guest that connects when virsh creates the VM."""

    def setUp(self):
        super().setUp()
        for patch in (mock.patch.object(orchestrator, "GRACE_SECONDS", 0.5), mock.patch.object(orchestrator, "VM_CHECK_SECONDS", 0),
                      mock.patch.object(power.SleepGuard, "start", return_value=None)):
            patch.start()
            self.addCleanup(patch.stop)
        self.db, self.links, self.messages = Database(":memory:"), [], []
        real = self.virsh.run

        def run(command, **options):
            done = real(command, **options)
            if command[0] == "virsh" and command[3] == "create" and done.returncode == 0:
                self.guest(self.virsh.created.find("devices/serial/source").get("path"))
            elif command[0] == "virsh" and command[3] == "destroy":
                for link in self.links:
                    link.close()
            return done

        patch = mock.patch("vm_kvm.subprocess.run", run)
        patch.start()
        self.addCleanup(patch.stop)

    def guest(self, path):
        link = socket.socket(socket.AF_UNIX)
        self.links.append(link)
        self.addCleanup(link.close)
        link.connect(path)  # fails if nobody listens before the VM starts
        run = Path(path).parent.name
        lines = [{"type": "hello", "v": 1, "run": run, "computer": "vm", "windows": "10"}]
        lines += [{"type": "event", "event": e} for e in self.messages]
        link.sendall(b"".join(json.dumps({"n": n, **item}).encode() + b"\n" for n, item in enumerate(lines)))

    def scan(self, *messages, **options):
        self.messages = list(messages)
        self.runner = orchestrator.Orchestrator(self.db, live.Broadcaster(), vm=vm_kvm, headless=True, agent_api=False,
                                                say=lambda text: None)
        sample = self.root / "s.exe"
        sample.write_bytes(b"MZ" + bytes(100))
        analysis_id, _ = asyncio.run(self.runner.analyze(sample, 30, "C:\\TestData", **options))
        return self.db.get_analysis(analysis_id)

    def test_clean_run(self):
        row = self.scan(*START, ev("dns_query", 100, query="a.example", results=""), END)
        self.assertEqual((row["verdict"], row["end_reason"], row["fake_net"], row["vm"]), ("clean", "finished", 0, "kvm"), row["error"])
        steps = {s["step"]: s["detail"] for s in self.db.get_steps(row["id"])}
        self.assertEqual(steps["snapshot_restored_after"]["current_snapshot"], "win10-lite-v1")
        self.assertEqual((steps["events_received"]["bad"], steps["events_received"]["lines"]), (0, 5))
        self.assertNotIn("fake_internet_off", steps)
        self.assertEqual(list((self.root / "runs").iterdir()), [])
        self.assertEqual(self.virsh.names, [])
        self.assertIsNone(self.runner.blocked)
        self.assertEqual(event_schema.SERIAL_RUNS, set())

    def test_process_that_starts_during_the_power_cut_is_not_clean(self):
        cut = vm_kvm.power_off

        def late():
            if self.virsh.names:
                late_event = ev("process_start", 110, ppid=100, guid="{110}", parent_guid="{100}")
                self.links[0].sendall(json.dumps({"n": 4, "type": "event", "event": late_event}).encode() + b"\n")
            cut()

        with mock.patch.object(vm_kvm, "power_off", late):
            row = self.scan(*START, END)
        self.assertEqual((row["verdict"], row["end_reason"]), ("inconclusive", "finished"))
        self.assertIn("just before the VM was switched off", row["end_detail"])

    def test_agent_that_never_speaks(self):
        self.guest = lambda path: None
        with mock.patch.object(vm_kvm, "AGENT_WAIT", 1):
            row = self.scan()
        self.assertEqual((row["status"], row["verdict"]), ("failed", "inconclusive"))
        self.assertIn("within 1 s of the VM start: nothing arrived on the serial port", row["error"])
        self.assertEqual(self.virsh.names, [])

    def test_changed_base_starts_nothing(self):
        self.seal(size=1)
        row = self.scan()
        self.assertIn("base disk has changed", row["error"])
        self.assertEqual((row["verdict"], self.virsh.calls), ("inconclusive", []))

    def test_failed_create_cleans_up(self):
        self.virsh.fails = "create"
        row = self.scan()
        self.assertIn("refused", row["error"])
        self.assertEqual((row["verdict"], list((self.root / "runs").iterdir())), ("inconclusive", []))

    def test_virtualbox_is_refused_without_the_agent_api(self):
        runner = orchestrator.Orchestrator(self.db, live.Broadcaster(), vm=vm, agent_api=False, say=lambda text: None)
        sample = self.root / "s.exe"
        sample.write_bytes(b"MZ")
        analysis_id, _ = asyncio.run(runner.analyze(sample, 30, "C:\\TestData"))
        self.assertIn("--vm virtualbox", self.db.get_analysis(analysis_id)["error"])


class BatchTest(EngineCase):
    """The whole base is hashed before the first and after the last scan of a queue."""

    def queue(self, name):
        return self.dash.post("/api/scans", params={"name": name, "timeout": 30, "queue": True},
                              content=b"MZ" + bytes(200)).json()["id"]

    def finish(self, analysis_id):
        self.take_task(analysis_id)
        self.send(analysis_id, *START, END)
        return self.result(analysis_id)

    def test_hashed_twice_for_a_batch_and_a_change_blocks(self):
        hashes = []
        self.fake_vm.verify_base = lambda: hashes.append(1) or "ab" * 32
        first, second = self.queue("a.exe"), self.queue("b.exe")
        self.finish(first)
        self.assertEqual(len(hashes), 1)
        self.fake_vm.verify_base = mock.Mock(side_effect=vm.VMError("the hash is wrong"))
        self.finish(second)
        self.assertIn("hash is wrong", self.dash.get("/api/scanner").json()["blocked"])
        self.assertEqual(self.upload().status_code, 409)


class HostStartTest(unittest.TestCase):
    def test_kvm_needs_no_token_and_no_agent_api(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(config, "AGENT_TOKEN_FILE", Path(folder) / "none"):
            agent, page, db, _ = main.build(":memory:", scans={"vm": vm_kvm}, network=False)
            self.assertIsNone(agent)
            self.assertEqual(len(main.servers(agent, page, "192.168.56.1", 8000, 8001)), 1)
            with self.assertRaises(SystemExit):
                main.build(":memory:")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Windows treats this option differently")
    def test_port_of_a_server_that_just_ended_is_free(self):
        server = socket.create_server(("127.0.0.1", 0))
        port = server.getsockname()[1]
        with self.assertRaises(SystemExit):
            main.check_free("127.0.0.1", port, "dashboard")  # still listening
        client = socket.create_connection(("127.0.0.1", port))
        accepted, _ = server.accept()
        accepted.close()  # this side closes first, so it keeps the port in TIME_WAIT
        client.close()
        server.close()
        main.check_free("127.0.0.1", port, "dashboard")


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
