# Fennec with KVM (Linux)

This is the main way to run Fennec. Every scan gets its own throwaway virtual machine: a sealed Windows disk that never changes, an empty overlay on top of it, a disc that carries the sample in, and a serial port that carries the events out. The VM has no network card.

> **State on 27 December 2026.** The parts below are written and tested against simulated tools. Results on the real VM are recorded in [PROGRESS.md](../PROGRESS.md); a line there that says "not run on the real VM yet" means exactly that.

The settings of the VM are in [vm-configuration.md](vm-configuration.md). The older VirtualBox setup still exists and is described there too.

## How a scan works

```
Linux host (trusted)                          Windows 10 VM sbx-<run> (hostile, thrown away)
job.iso: sample + job.json  ----------------> read-only CD drive --> agent --> runs the sample
overlay.qcow2 on the sealed base  ----------> disk                     |  reads Sysmon, the Security log
events.sock  <-------- COM1 (one direction) <--------------------------'  and the test folder
```

1. Fennec checks that the PC and the base are ready. Any problem refuses the scan and is shown.
2. It powers off leftover `sbx-<number>` VMs and deletes their folders.
3. It creates `overlay.qcow2` and `job.iso` in the run's own folder and listens on `events.sock`.
4. It starts the VM with `virsh create`. Such a VM is transient: libvirt keeps no definition of it.
5. The agent reads the job from the disc, checks the sample's SHA-256, records the test folder and starts the sample as a normal user.
6. Events arrive as numbered lines. A missing or damaged line is reported as lost events, and the verdict can then not be "no threat detected".
7. The run ends when every process of the sample has ended, at the time limit, when you stop it, or 420 seconds after the VM started. Fennec ends it by cutting the power; it never sends a command into a running VM.
8. The run's folder is deleted and the report is written.

## Files

| Path | What it is |
|---|---|
| `/var/lib/sbx/base/win10-lite-v1.qcow2` | The sealed base disk. Owned by root, mode 0444, never started after sealing |
| `/var/lib/sbx/base/win10-lite-v1.json` | Its SHA-256, Windows build, variant and tool versions |
| `/var/lib/sbx/runs/<run>/` | Overlay, job disc and socket of one run. Deleted afterwards |
| `host/kvm/run.xml` | The VM definition every run is made from |
| `host/data/` | Database, evidence and reports |

## Prepare it once

Needed on the host: KVM, libvirt, `qemu-img`, `xorriso`, `virt-viewer`, Python 3 and, to build the samples, `mcs` (Mono). Nested virtualization must be off and AppArmor on. Your user must be in the group `libvirt`.

1. **Python environment and page.** `python3 -m venv host/.venv && host/.venv/bin/pip install -r host/requirements.txt`, then `cd dashboard && npm ci && npm run build`.
2. **Check `win10-lite`.** With that VM shut off, as a normal user: `bash host/kvm/check-win10.sh`. It works on a copy and tests the serial port, Sysmon and the recording of renames.
3. **Build the setup disc**, as a normal user: `bash host/kvm/fennec-kvm.sh cd`. The VM has no internet, so the disc holds everything: Python, its packages and Sysmon, each checked by hash.
4. **Copy the VM.** `sudo bash host/kvm/fennec-kvm.sh import` copies the disk and defines a maintenance VM named `sbx-setup`. The VMs `win10` and `win10-lite` are never changed.
5. **Turn off Tamper Protection inside the copy.** Start it (`virsh -c qemu:///system start sbx-setup && virt-viewer -c qemu:///system --attach sbx-setup`), then Windows Security > Virus & threat protection > Manage settings > Tamper Protection. Windows lets no script do this. While it is on, Defender stays on and may delete samples.
6. **Install Fennec's part.** In the VM, open the CD drive `SBXSETUP` and double-click `setup.cmd`. It ends by shutting Windows down. On the laptop above it took about two minutes.
7. **Start `sbx-setup` once more and touch nothing** for 4 minutes, so the agent shows that it starts by itself. Then `virsh -c qemu:///system shutdown sbx-setup`.
8. **Seal it.** `sudo bash host/kvm/fennec-kvm.sh seal` writes the disk as one file without a backing file, hashes it and makes it read-only. It refuses if step 6 or 7 did not succeed.

## Scan

```bash
cd host && .venv/bin/python main.py
```

Open http://127.0.0.1:8001, choose **KVM** and drop an `.exe`. From the command line, with `main.py` stopped: `.venv/bin/python analyze.py --vm kvm file.exe`.

`win10` and `win10-lite` must be shut off during a scan. The longest time limit is 300 seconds, because the whole run ends after 420.

## What KVM runs cannot see

These limits are printed in every KVM report:

- The Windows image is unofficial: the Ankh Tech build of Windows 10 Pro 22H2, 19045.6456.
- This VM has no network. A domain lookup or connection fails, is listed as an attempt, and does not change the verdict by itself. What a program would do online is not seen.
- Sysmon reports the parent that a new process declares. A faked parent is not detected.

## Problems

| What you see | What to do |
|---|---|
| "The sealed base disk ... does not exist yet" | Do steps 3 to 8 above |
| "The base disk has changed since it was sealed" | Do not scan. Find out why, then import and seal again |
| "Shut down win10-lite first" | Shut that VM down inside Windows |
| "Nested virtualization is on" | It must be off in the `kvm_intel` or `kvm_amd` module |
| The agent did not connect | Windows stopped at a password screen, or the agent does not start at login. Repeat from step 4 (`remove-setup` first) |
