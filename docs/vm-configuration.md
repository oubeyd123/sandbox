# VM configuration and reset between analyses

This describes the KVM virtual machine that every analysis runs in. How to prepare and use it is in [kvm.md](kvm.md). The older VirtualBox VM is at the end.

## Host

As recorded on 26 December 2026:

| Item | Value |
|---|---|
| PC | ASUS Vivobook X1605VA, Core i5-13500H, 7.4 GiB memory |
| System | Linux Mint 27 (Ubuntu 26.04 base), kernel 7.3.0-23-generic |
| QEMU | 10.2.1 (`1ubuntu3.4`) |
| libvirt | 12.0.0 (`1ubuntu5.7`), connection `qemu:///system` |
| Nested virtualization | Off |
| Confinement | AppArmor enforcing; QEMU runs as uid 64055, not root |

## Windows

| Item | Value |
|---|---|
| Source | A copy of the VM `win10-lite`. The original is never used for a run |
| Edition and build | Windows 10 Pro 22H2, 19045.6456 |
| Origin | **Unofficial**: the Ankh Tech build. It was not scanned or compared with Microsoft's. Treated as untrusted; no real accounts in it |
| Install ISO, SHA-256 | `48ad0f60459cef8e8a24c7e5011820c5935da9750f9920ff57ac6a132224978d` |
| Microsoft Defender | Was running in the original, so it is one of the two variants that include it. In the sealed base its service runs, but real-time protection is off, so that it does not delete samples |
| Logon | Automatic, with a local test account that has no password |
| Sealed base | `win10-lite-v1`, sealed 2026-12-27 20:56:58 UTC, 13,643,481,088 bytes |
| Sealed base, SHA-256 | `434b291df424ec20d3fda4ac4c1afde5bd160369ab426126e72d7c977d0d32ce` (also in every report) |

## Virtual hardware

Everything the VM has:

| Device | Setting |
|---|---|
| Machine | `pc-q35-10.2`, legacy BIOS |
| Processor, memory | 1 vCPU (`host-passthrough`, `vmx` disabled), 2 GiB |
| Disk | One SATA disk, 32 GiB: this run's qcow2 overlay on the sealed base |
| Disc drive | One SATA CD drive, read-only: this run's `job.iso` |
| Serial port | COM1, connected to a Unix socket on the host. Events go out; the host never writes to it |
| Screen | Plain VGA. VNC with no listener |
| Input | PS/2 keyboard and mouse |

**Not present:** network card, USB controller, sound, SPICE, QXL, virtio devices, shared folders, guest agent, shared clipboard, memory balloon.

A restart inside Windows ends the run (`on_reboot` is `destroy`). Otherwise the agent would start again and run the sample twice. The report then says that the VM switched off, and the verdict cannot be "no threat detected".

## Software inside the VM

| Software | Role |
|---|---|
| Sysmon 15.31, installed under the neutral name `SvcHelper64`, with `guest-setup/sysmon-config.xml` | Records process start and end, file creation and deletion, registry, DNS and connection attempts, and threads started in other processes |
| Windows file auditing | Security event 4663 names the process behind each write, rename and deletion in the test folder |
| Python 3.12.10 with psutil 7.2.2, pywin32 312, requests 2.34.2 | Runs the agent |
| The agent (`agent/`) | Starts at login. Reads the job disc, records and watches the test folder, starts the sample, sends every event to COM1 |
| Test folder `C:\TestData` | 19 fixed files with made-up data, made by `prepare-snapshot.ps1` |

The sample runs as a normal user by default: Administrators group denied, no privileges, Medium integrity. Windows then refuses it the agent and Sysmon. The report says which rights it had.

## Isolation

- With no network card, the sample cannot reach the internet, the home network or the host.
- Samples go in on a read-only disc. It holds no secret, because the sample can read it.
- Events come out through one serial port. The host limits line length, event count and total size, checks every field, and never executes or opens anything named by the VM.
- The overlay is never opened on the host after a run. It is deleted.
- The web page listens on 127.0.0.1 only.
- Text from the VM is escaped in every report. `report.html` has no script and loads nothing.

**What is not claimed.** No sandbox is proof against escape. Fennec reduces the devices a sample could attack, but it does **not detect** an escape onto the host. Only harmless samples may be run on this PC.

## Reset between analyses

There is nothing to restore, because nothing is reused. Each run starts from the same read-only file with an empty overlay.

| Step in the report | What happens | What it records |
|---|---|---|
| `vm_before_state` | State before anything | Base name and SHA-256, settings |
| `snapshot_restored_before` | Leftover run VMs and folders are removed; the base is checked | Time taken, base name (`current_snapshot`), base SHA-256 (`current_snapshot_uuid`) |
| `vm_started` | A new VM starts on a new overlay | |
| `agent_connected` | The agent has the job | Computer name, Windows version |
| `sample_started`, `collection_ended` | The observation | PID, reason for the end, processes still running |
| `snapshot_restored_after` | Power off, overlay deleted | The same facts again |

Before each run, Fennec checks the base's size, time and permissions. Its full SHA-256 takes long for a file of about 13 GB, so it is computed before and after a batch. The hash in a report is therefore the one recorded when the base was sealed, not one computed during that run.

There is a second, independent proof from inside the VM: the agent hashes every file of the test folder before the sample starts. The report combines them into one listing hash and compares it with the previous analysis.

The demonstration with two runs is in [reset-demonstration.md](reset-demonstration.md).

## The VirtualBox VM (older, optional)

Fennec can still use a VirtualBox VM named `windows 10` on a Windows host: 4096 MB, host-only network 192.168.56.0/24, clean snapshot `ReadyForAnalysis`. It differs in these points:

- Events travel over the host-only network to `host/agent_api.py` with a token, not over a serial port.
- An optional fake internet (`host/fakenet.py`) answers DNS, HTTP and HTTPS on 192.168.56.1. Nothing is forwarded.
- The reset is `VBoxManage snapshot restore`. The report shows the snapshot's name and UUID.
- `host/harden-pc.ps1`, `host/hide-vm.ps1` and `host/finish-snapshot.ps1` set up the firewall, the hardware names and the snapshot.

To build it: install Windows 10, make the setup disc with `guest-setup\build-cd.ps1`, and in the VM as administrator run `D:\setup.ps1` (needs the internet once), turn off Tamper Protection, then run `D:\update-vm.ps1`. When the VM is off, run `host\finish-snapshot.ps1` on the PC.
