"""Helper of check-win10.sh: makes the test VM's definition and reads its serial port.

    check_win10.py define <disk> <cd> <socket> < win10-lite.xml > test.xml
    check_win10.py listen <socket> <results file>

"pty" as the socket makes a terminal device instead; listen then takes its path (/dev/pts/N).

The VM is untrusted: what it sends is only parsed, limited in size and shown as plain text.
"""

import json
import os
import re
import select
import socket
import sys
import time
import tty
import xml.etree.ElementTree as ET

NAME = "sbx-check"
MAX_BYTES = 4_000_000
MAX_LINE = 16_384
WAIT = 15 * 60  # seconds for Windows to start and for the user to start the check
REMOVE = ("interface", "channel", "console", "serial", "redirdev", "hostdev", "filesystem", "sound",
          "memballoon", "watchdog", "graphics", "audio", "tpm", "rng", "shmem", "vsock", "smartcard", "parallel")


def define(source, disk, cd, path):
    """win10-lite's definition with another name and disk, and without what a sandbox must not have."""
    domain = ET.fromstring(source)
    for tag in ("uuid", "title", "description", "metadata", "seclabel"):
        for node in domain.findall(tag):
            domain.remove(node)
    domain.find("name").text = NAME
    devices = domain.find("devices")
    for tag in REMOVE:
        for node in devices.findall(tag):
            devices.remove(node)
    for node in devices.findall("controller"):
        if node.get("type") == "virtio-serial":
            devices.remove(node)
    files, seen = {"disk": disk, "cdrom": cd}, set()
    for node in devices.findall("disk"):
        kind = node.get("device", "disk")
        if kind not in files or kind in seen:
            devices.remove(node)  # never another disk of this PC
            continue
        seen.add(kind)
        node.set("type", "file")
        for tag in ("source", "backingStore"):
            for old in node.findall(tag):
                node.remove(old)
        ET.SubElement(node, "source", file=files[kind])
        driver = node.find("driver")
        if driver is None:
            driver = ET.SubElement(node, "driver", name="qemu")
        driver.set("type", "qcow2" if kind == "disk" else "raw")
    if seen != set(files):
        raise SystemExit("win10-lite needs one disk and one CD drive for this check.")
    serial = ET.SubElement(devices, "serial", type="pty" if path == "pty" else "unix")
    if path != "pty":
        ET.SubElement(serial, "source", mode="bind", path=path)
    ET.SubElement(ET.SubElement(serial, "target", type="isa-serial", port="0"), "model", name="isa-serial")
    ET.SubElement(ET.SubElement(devices, "graphics", type="vnc"), "listen", type="none")
    ET.SubElement(devices, "audio", id="1", type="none")
    ET.SubElement(devices, "memballoon", model="none")
    return ET.tostring(domain, encoding="unicode")


def plain(text, limit=700):
    return re.sub(r"[^\x20-\x7e\u00a1-\u024f]", " ", str(text))[:limit]


class Reader:
    """Splits the stream into lines, checks each one and looks for gaps in the numbers."""

    def __init__(self):
        self.buffer, self.results, self.bad, self.missing, self.next, self.skip = b"", {}, 0, 0, 0, False

    def feed(self, data):
        self.buffer += data
        *lines, self.buffer = self.buffer.split(b"\n")
        for line in lines:
            if self.skip:  # the end of a line that was too long
                self.skip = False
            else:
                self._line(line)
        if len(self.buffer) > MAX_LINE:
            self.buffer, self.skip = b"", True
            self.bad += 1

    def _line(self, line):
        try:
            item = json.loads(line.decode("utf-8"))
            number, check, data = item["n"], item["check"], item["data"]
            if type(number) is not int or number < self.next or not isinstance(check, str):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError):
            self.bad += 1
            return
        self.missing += number - self.next
        self.next = number + 1
        if check != "fill" and len(self.results) < 20:
            self.results[plain(check, 40)] = data if isinstance(data, dict) else {}

    @property
    def done(self):
        return "done" in self.results


def verdicts(reader):
    """(passed, sentence) for each question of the plan."""
    r = reader.results
    get = lambda check, key: r.get(check, {}).get(key)
    number = lambda check, key: get(check, key) if type(get(check, key)) in (int, float) else 0
    seconds = number("serial_speed", "seconds")
    speed = f"{number('serial_speed', 'lines') * 0.5 / seconds:.0f} KB per second" if seconds > 0 else "speed not known"
    lines = [
        (bool(r), "Windows can write to the serial port"),
        (reader.done and not reader.missing and not reader.bad,
         f"Nothing was lost on the way ({reader.missing} missing, {reader.bad} unreadable; {speed})"),
        (get("sysmon_install", "service") == "Running",
         f"Sysmon {plain(get('sysmon_install', 'version') or '?', 40)} installs and runs"),
        (number("sysmon_events", "process_start") > 0 and get("sysmon_events", "saw_the_renaming_process") is True,
         "Sysmon records new processes"),
        (number("rename", "old_and_new_name") == 10, "Renames show the old and the new name"),
        (number("rename", "with_the_right_process") == 10, "Renames show which process did them"),
    ]
    return lines


def connect(path):
    """A file descriptor for the VM's serial port."""
    if path.startswith("/dev/pts/"):
        link = os.open(path, os.O_RDWR | os.O_NOCTTY)
        tty.setraw(link)
        return link
    with socket.socket(socket.AF_UNIX) as link:
        link.connect(path)
        return link.detach()


def listen(path, results):
    end, reader, received, link = time.monotonic() + WAIT, Reader(), 0, connect(path)
    try:
        while not reader.done and time.monotonic() < end and received < MAX_BYTES:
            if not select.select([link], [], [], 5)[0]:
                continue
            data = os.read(link, 65536)
            if not data:
                break
            received += len(data)
            reader.feed(data)
    except OSError:
        pass  # the VM was switched off
    finally:
        os.close(link)
    out = [f"{'PASS' if ok else 'FAIL'}  {text}" for ok, text in verdicts(reader)]
    if not reader.done:
        out.append("The check did not reach its end.")
    out.append("")
    for check, data in reader.results.items():
        out.append(f"[{check}]")
        out += [f"  {plain(k, 60)}: {plain(v)}" for k, v in list(data.items())[:30]]
    text = "\n".join(out) + "\n"
    with open(results, "w", encoding="utf-8") as file:
        file.write(text)
    print(text)


if __name__ == "__main__":
    if sys.argv[1:2] == ["define"] and len(sys.argv) == 5:
        print(define(sys.stdin.read(), *sys.argv[2:]))
    elif sys.argv[1:2] == ["listen"] and len(sys.argv) == 4:
        listen(*sys.argv[2:])
    else:
        sys.exit(__doc__)
