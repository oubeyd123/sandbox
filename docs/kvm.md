# Fennec with KVM (Linux)

Fennec can run its lab VM with **VirtualBox** or with **KVM**. KVM is part of Linux, so it is greyed out on Windows. The choice is on the scan page ("Virtual machine"), or `--vm kvm` / `--vm virtualbox` for `main.py` and `analyze.py`. Without a choice, Fennec takes VirtualBox if it is installed, otherwise KVM.

A VirtualBox VM cannot be reused here: this guide makes a new one, once.

> The KVM part was tested against a simulated `virsh` only, not yet on a real Linux PC. If a step stops, its message says where.

## 1. Install

Debian or Ubuntu:

```bash
sudo apt install qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients virt-viewer nftables xorriso openssl python3-venv
sudo usermod -aG libvirt $USER
```

Fedora: `sudo dnf install @virtualization virt-viewer nftables xorriso openssl`, then the same `usermod`.

Log out and in again. Then, in the project folder:

```bash
python3 -m venv host/.venv
host/.venv/bin/pip install -r host/requirements.txt
(cd dashboard && npm install && npm run build)
sudo bash host/kvm/fennec-kvm.sh check
```

`dashboard/dist` can also be copied from a PC where it is already built; Node.js is then not needed. Continue when `check` says PASSED.

## 2. The closed network

```bash
sudo bash host/kvm/fennec-kvm.sh network
```

It makes the network `fennec` (192.168.56.0/24, this PC is 192.168.56.1) with no way out. The firewall lets the VM reach only the agent port, the fake internet's ports and ping, and blocks connections from the PC to the VM. It also lets normal programs on this PC use ports from 21 up, so that Fennec does not need root.

VirtualBox's host-only network uses the same address: if VirtualBox is on this PC too, only one of the two networks can be on.

## 3. The VM

You need a Windows 10 64-bit ISO.

```bash
sudo bash host/kvm/fennec-kvm.sh create ~/Downloads/Windows10.iso
sudo bash host/kvm/fennec-kvm.sh internet on
virsh -c qemu:///system start fennec-win10
virt-viewer -c qemu:///system fennec-win10
```

Install Windows with a local account that is an administrator. Give the PC and the user ordinary names, without "lab", "test" or "sandbox". Do not install the virtio tools: they are not needed, and they reveal the VM.

Defaults: 4 processors, 4096 MB, 100 GB. To change them: `sudo FENNEC_CPUS=2 FENNEC_MEMORY=6144 bash host/kvm/fennec-kvm.sh create ...`

## 4. Fennec's part inside Windows

On the Linux PC:

```bash
sudo bash host/kvm/fennec-kvm.sh cd
cd host && .venv/bin/python main.py
```

In the VM, in PowerShell **as administrator** (`D:` is the setup CD):

1. `powershell -ExecutionPolicy Bypass -File D:\setup.ps1` installs Python and Sysmon. This needs the internet.
2. Shut Windows down. On the Linux PC: `sudo bash host/kvm/fennec-kvm.sh internet off`, then start the VM again.
3. Turn off Tamper Protection in Windows Security.
4. `powershell -ExecutionPolicy Bypass -File D:\update-vm.ps1` installs the agent, prepares the clean state and shuts Windows down. `main.py` must be running.

## 5. The clean snapshot

With Windows shut down:

```bash
sudo bash host/kvm/fennec-kvm.sh finish
```

It ejects the CD, removes the internet card and takes the snapshot `ReadyForAnalysis`.

## 6. Scan

```bash
cd host && .venv/bin/python main.py
```

Open http://127.0.0.1:8001, choose **KVM** and drop an `.exe`. The page warns if the snapshot is not isolated. First try `samples/01_*.exe` to check everything.

## Problems

| What you see | What to do |
|---|---|
| KVM greyed out | The reason is written under "Virtual machine" |
| "This PC has no address 192.168.56.1" | `sudo bash host/kvm/fennec-kvm.sh network` |
| "authentication unavailable" or "permission denied" from virsh | You are not in the group `libvirt`, or did not log in again |
| The scan stays on "Starting Windows" | Is the agent installed (step 4)? Was the snapshot taken after it? |
| Some fake internet ports could not be used | Another program (a web or mail server) uses them on this PC |

## What differs from VirtualBox

- There are no Guest Additions, no USB, no sound, no shared clipboard and no shared folder.
- libvirt gives snapshots no UUID. The report shows the snapshot's name and creation time as proof of the reset.
- The hardware names are a Dell's, the disk a Samsung's, the network card an Intel's, and the CPU's hypervisor flag is off. A sample can still find QEMU's PCI devices and ACPI tables.
