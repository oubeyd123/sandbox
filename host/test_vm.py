"""Tests for vm.py against a fake VBoxManage. No real VM is touched.

Run from this folder: python -m unittest
"""

import subprocess
import unittest
from unittest import mock

import vm


class FakeVBox:
    def __init__(self, state="poweroff", snapshots=("ReadyForAnalysis",)):
        self.state = state
        self.snapshots = snapshots
        self.state_after_restore = "poweroff"
        self.busy_reads = 0  # how many reads fail because VirtualBox is switching the VM
        self.locked_calls = 0  # how many calls fail with a lock error after a power off
        self.calls = []

    def run(self, command, **_):
        args = command[1:]
        if args[0] == "showvminfo" and self.busy_reads:
            self.busy_reads -= 1
            return self.reply(1, stderr="VBoxManage.exe: error: The object is not ready\n"
                                        "Details: code E_ACCESSDENIED (0x80070005), component SessionMachine")
        if args[0] == "showvminfo":
            lines = [f'VMState="{self.state}"', 'VMStateChangeTime="2026-12-17T17:31:24"']
            for i, name in enumerate(self.snapshots):
                lines.append(f'SnapshotName{"-1" * i}="{name}"')
            lines.append('CurrentSnapshotName="ignored"')
            return self.reply(stdout="\n".join(lines))

        self.calls.append(args[2] if args[0] == "controlvm" else args[0])
        if args[0] == "controlvm":
            self.state = "poweroff"
        elif self.locked_calls:
            self.locked_calls -= 1
            return self.reply(1, stderr="error: The machine is already locked by a session")
        elif args[0] == "discardstate":
            self.state = "poweroff"
        elif args[0] == "snapshot":
            self.state = self.state_after_restore
        elif args[0] == "startvm":
            self.state = "running"
        return self.reply()

    @staticmethod
    def reply(code=0, stdout="", stderr=""):
        return subprocess.CompletedProcess([], code, stdout, stderr)


class VMTest(unittest.TestCase):
    def use(self, fake):
        for patch in (
            mock.patch("vm.subprocess.run", fake.run),
            mock.patch("vm.time.sleep"),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        return fake

    def test_reads_state_and_nested_snapshots(self):
        self.use(FakeVBox("paused", ("Base", "ReadyForAnalysis")))
        self.assertEqual(vm.state(), "paused")
        self.assertEqual(vm.snapshots(), ["Base", "ReadyForAnalysis"])

    def test_missing_snapshot_leaves_a_running_vm_alone(self):
        fake = self.use(FakeVBox("running", ()))
        with self.assertRaisesRegex(vm.VMError, "no snapshot"):
            vm.restore()
        self.assertEqual(fake.state, "running")
        self.assertEqual(fake.calls, [])

    def test_restore_powers_off_first(self):
        fake = self.use(FakeVBox("running"))
        vm.restore()
        self.assertEqual(fake.calls, ["poweroff", "snapshot"])

    def test_restore_discards_a_saved_state(self):
        fake = self.use(FakeVBox("saved"))
        vm.restore()
        self.assertEqual(fake.calls, ["discardstate", "snapshot"])

    def test_restore_waits_for_the_lock(self):
        fake = self.use(FakeVBox("running"))
        fake.locked_calls = 2
        vm.restore()
        self.assertEqual(fake.calls, ["poweroff", "snapshot", "snapshot", "snapshot"])

    def test_restore_rejects_a_snapshot_of_a_running_vm(self):
        fake = self.use(FakeVBox())
        fake.state_after_restore = "saved"
        with self.assertRaisesRegex(vm.VMError, "shut down"):
            vm.restore()

    def test_power_off_when_already_off_does_nothing(self):
        fake = self.use(FakeVBox("aborted"))
        vm.power_off()
        self.assertEqual(fake.calls, [])

    def test_a_busy_virtualbox_is_asked_again(self):
        fake = self.use(FakeVBox("running"))
        fake.busy_reads = 3
        self.assertEqual(vm.state(), "running")
        fake.busy_reads = 10**9
        with mock.patch("vm.time.monotonic", side_effect=[0, 5, 99]), self.assertRaisesRegex(vm.VMError, "not ready"):
            vm.state()  # gives up in the end, with the real message

    def test_five_cycles(self):
        fake = self.use(FakeVBox())
        for _ in range(5):
            vm.restore()
            vm.start()
            self.assertEqual(vm.state(), "running")
            vm.power_off()
            self.assertEqual(vm.state(), "poweroff")
        self.assertEqual(fake.calls, ["snapshot", "startvm", "poweroff"] * 5)


if __name__ == "__main__":
    unittest.main()
