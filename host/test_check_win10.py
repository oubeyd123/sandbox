"""The laptop check: its VM definition and its reading of the serial port. No VM needed."""

import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent / "kvm"))
if sys.platform != "win32":
    import check_win10

SOURCE = """<domain type='kvm'><name>win10-lite</name><uuid>5f3f3a52-9a56-4c5c-8c1f-0a4a2c1f6d11</uuid>
<memory unit='KiB'>2097152</memory><vcpu placement='static'>1</vcpu>
<os><type arch='x86_64' machine='pc-q35-10.2'>hvm</type><boot dev='hd'/><boot dev='cdrom'/></os>
<features><acpi/><apic/><vmport state='off'/></features>
<cpu mode='host-passthrough' check='none' migratable='on'><feature policy='disable' name='vmx'/></cpu>
<devices><emulator>/usr/bin/qemu-system-x86_64</emulator>
<disk type='file' device='disk'><driver name='qemu' type='qcow2' discard='unmap'/>
<source file='/var/lib/libvirt/images/win10-lite.qcow2'/><target dev='sda' bus='sata'/></disk>
<disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='/x/install.iso'/>
<target dev='sdb' bus='sata'/><readonly/></disk>
<disk type='block' device='disk'><source dev='/dev/sda'/><target dev='sdc' bus='sata'/></disk>
<interface type='network'><source network='default'/></interface>
<controller type='usb' index='0' model='none'/><controller type='virtio-serial' index='0'/>
<serial type='pty'><target type='isa-serial' port='0'/></serial><console type='pty'/>
<graphics type='vnc'><listen type='none'/></graphics><audio id='1' type='none'/>
<video><model type='vga' vram='16384' heads='1'/></video>
<watchdog model='itco' action='reset'/><memballoon model='virtio'/></devices></domain>"""


def lines(*items):
    return b"".join(json.dumps({"n": n, "check": c, "data": d}).encode() + b"\n" for n, c, d in items)


GOOD = [(0, "windows", {"name": "Windows 10 Pro"}), (1, "fill", "x"), (2, "serial_speed", {"lines": 256, "seconds": 12.8}),
        (3, "sysmon_install", {"service": "Running", "version": "15.15"}),
        (4, "rename", {"old_and_new_name": 10, "with_the_right_process": 10}),
        (5, "sysmon_events", {"process_start": 3, "saw_the_renaming_process": True}), (6, "done", {})]


@unittest.skipIf(sys.platform == "win32", "for the Linux host")
class DefineTest(unittest.TestCase):
    def test_copy_has_only_what_it_needs(self):
        text = check_win10.define(SOURCE, "/i/copy.qcow2", "/i/check.iso", "/s/x.sock")
        domain = ET.fromstring(text)
        self.assertEqual((domain.findtext("name"), domain.find("uuid")), ("sbx-check", None))
        self.assertEqual([d.find("source").attrib for d in domain.findall("devices/disk")],
                         [{"file": "/i/copy.qcow2"}, {"file": "/i/check.iso"}])
        for gone in ("interface", "console", "watchdog", "win10-lite", "virtio", "/dev/sda", "install.iso"):
            self.assertNotIn(gone, text)
        self.assertEqual(domain.find("devices/memballoon").get("model"), "none")
        self.assertEqual(domain.find("devices/serial/source").get("path"), "/s/x.sock")


    def test_terminal_device_instead_of_a_socket(self):
        serial = ET.fromstring(check_win10.define(SOURCE, "/a", "/b", "pty")).find("devices/serial")
        self.assertEqual((serial.get("type"), serial.find("source")), ("pty", None))


@unittest.skipIf(sys.platform == "win32", "for the Linux host")
class ReaderTest(unittest.TestCase):
    def read(self, data, size=7):
        reader = check_win10.Reader()
        for i in range(0, len(data), size):
            reader.feed(data[i:i + size])
        return reader

    def passed(self, reader):
        return [ok for ok, _ in check_win10.verdicts(reader)]

    def test_all_good(self):
        self.assertEqual(self.passed(self.read(lines(*GOOD))), [True] * 6)

    def test_lost_line_is_noticed(self):
        reader = self.read(lines(*GOOD[:1], *GOOD[2:]))
        self.assertEqual((reader.missing, self.passed(reader)[1]), (1, False))

    def test_hostile_input(self):
        junk = b"\xff\xfe\n[1]\n{}\n" + b"[" * 5000 + b"\n" + b"A" * 50_000 + b"\n" + b'{"n":true,"check":"x","data":{}}\n'
        reader = self.read(junk + lines(*GOOD), 4096)
        self.assertTrue(reader.done)
        self.assertGreaterEqual(reader.bad, 5)
        self.assertEqual(self.passed(self.read(lines((0, "rename", {"old_and_new_name": "10"}), (1, "serial_speed", {"seconds": "a"})))),
                         [True, False, False, False, False, False])
        self.assertNotIn("\x1b", check_win10.plain("a\x1b[2Jb\u202e"))

    def test_listen(self):
        # Also on a terminal device, which must not change what passes through it.
        master, slave = os.openpty()
        with tempfile.TemporaryDirectory() as folder, mock.patch("builtins.print"):
            threading.Timer(0.3, os.write, (master, lines(*GOOD))).start()
            check_win10.listen(os.ttyname(slave), folder + "/r")
            self.assertEqual(Path(folder, "r").read_text(encoding="utf-8").count("PASS"), 6)
        os.close(master)
        os.close(slave)
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as server:
            server.bind(folder + "/s")
            server.listen()

            def vm():
                link, _ = server.accept()
                link.sendall(lines(*GOOD))
                link.close()
            thread = threading.Thread(target=vm)
            thread.start()
            with mock.patch("builtins.print"):
                check_win10.listen(folder + "/s", folder + "/r")
            thread.join()
            text = Path(folder, "r").read_text(encoding="utf-8")
        self.assertEqual((text.count("PASS"), text.count("FAIL")), (6, 0))


if __name__ == "__main__":
    unittest.main()
