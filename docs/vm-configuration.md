# VM configuration and reset between analyses

This describes the VirtualBox VM. For KVM on Linux, see [kvm.md](kvm.md); the reset steps and the report are the same.

## The analysis VM

| Item | Setting |
|---|---|
| Hypervisor | Oracle VirtualBox 7.2.24 on Windows 11 (host) |
| VM name | `windows 10` |
| Guest system | Windows 10, 64-bit |
| Memory, CPUs | 4096 MB, 3 vCPUs (2 recommended: the host runs Hyper-V, which slows VirtualBox) |
| Network adapter 1 | **Host-only**, network 192.168.56.0/24. VM = 192.168.56.101 (fixed), host = 192.168.56.1 |
| Network adapter 2 | **Off** for analyses (NAT was used only to install Python and Sysmon) |
| Clipboard, drag and drop | **Off** for analyses (clipboard was host→guest only, during setup) |
| Shared folders | None. Files enter the VM only through the host API (the sample) or a virtual CD (setup) |
| Clean snapshot | `ReadyForAnalysis`, taken with Windows shut down |

### Software inside the VM

| Software | Role |
|---|---|
| Sysmon64 (Sysinternals) with `guest-setup/sysmon-config.xml` | Logs process creation/end (events 1, 5), file creation/deletion (11, 23), registry (12–14), network (3, 22), remote threads (8). SHA-256 of every started program. Log size 256 MB. |
| Windows file auditing | "File System" success auditing, plus an audit rule (SACL) on the test folder for write, append, delete, permission and owner changes. Gives Security event 4663 with the process ID behind each change. |
| Python 3.12.10 + psutil, pywin32, requests | Runs the agent |
| Agent (`agent/`) | Scheduled task `SandboxAgent`, started at logon, elevated. Says hello to the host, receives the task, records the test folder, watches it, runs the sample and streams all events to the host every second. |
| Test folder `C:\TestData` | Fixed fake data (invoices, notes, contacts, photos), created by `prepare-snapshot.ps1`, always the same content |

Microsoft Defender real-time protection and Windows Update are off, so they neither remove the sample nor change the VM between analyses. Windows Search, SysMain and automatic maintenance are off too, and the snapshot is only prepared once Windows has finished its pending update work: otherwise every analysis would repeat that work and be slowed down by it.

Sysmon does not log file and registry changes made by programs in `C:\Windows\WinSxS` and `C:\Windows\servicing` (Windows' own update installer).

### Isolation

- The VM's only network is host-only. It cannot reach the internet or the home network.
- The host firewall lets the VM reach a single port: TCP 8000 on 192.168.56.1, the agent API (rule "Sandbox - agent from VM"), plus ping.
- The agent API needs a secret token (`host/data/agent-token.txt`), accepts only events in a strict format (size limits, known event types), and cannot read or start analyses. It only gives the agent the sample of the analysis in progress.
- The dashboard listens on 127.0.0.1 only and refuses other web origins.
- Everything the VM sends is treated as untrusted data and is never executed.
- `host/harden-pc.ps1` (once, as administrator) closes the PC side of the host-only network: no file sharing, network client, IPv6, NetBIOS or discovery on that adapter, so the PC never answers name lookups there or signs in to the VM (which would leak a password hash). The firewall blocks everything from the VM except TCP 8000 and ping, whatever other programs allowed, and blocks every connection from the PC to the VM.
- `host/finish-snapshot.ps1` takes the clean snapshot without the setup CD (it holds the agent token) and without USB controllers.
- The sample runs as a normal user by default: the agent (administrator, High integrity) launches it with its own token minus the Administrators group (deny-only), minus every privilege, at Medium integrity. Windows then refuses it the agent's memory (session token), stopping the agent or Sysmon, and the agent folder, which `install-agent.ps1` locks to SYSTEM and administrators (`config.json` holds the agent token). UAC is set to "Always notify", so the sample can't get administrator rights back quietly. The scan page has a "Run as administrator" switch for a sample that seems to hold back; the report says which rights the sample had. Sysmon logs any process opening the agent with rights to read its memory or stop it; from the sample's tree, that is a tampering finding.
- Fake internet (on by default, switch on the scan page): `host/fakenet.py` answers DNS, HTTP, HTTPS and a list of other ports on 192.168.56.1 during a scan only; nothing is forwarded. The VM's gateway and DNS point there (set inside Windows by `guest-setup/network.ps1` when the VM has a fixed address, by VirtualBox's DHCP server otherwise), the VM trusts its certificate authority (`prepare-snapshot.ps1`), and `harden-pc.ps1` opens exactly those ports. Requests are written as events by the PC, so the VM cannot fake them, and matched to processes through Sysmon's connection events (same source port). Limits: traffic to an IP address written into a program is not redirected (attempt only), and programs with their own trusted list (most Python programs) refuse our HTTPS certificate (server name only).
- Hiding the VM: `host/hide-vm.ps1` (run with the VM off, before `update-vm.ps1`) gives it a Dell's BIOS, a Samsung disk, an LG CD drive and an Intel network address. Sysmon runs as `SvcHelper64`, the agent as `UpdateHelper.exe` from `C:\ProgramData\UpdateHelper`, Windows has a few personal files and recent documents, and the agent moves the mouse during scans. Still visible: Guest Additions (kept), the CPU's hypervisor flag, ACPI tables, Sysmon's event log name, a 1-2 minute uptime. A sample that looks for a VM by name in a command line and then does nothing gets **Inconclusive**, not clean.
- The supervisor limits what the VM can do to it: 200 000 events per analysis (more are dropped and the analysis says so, so it is never called clean), one hello per second and none while a scan runs, control and right-to-left characters shown as `?`. File matching is indexed, so thousands of renamed files take under a second, and no detection pattern takes more than a few milliseconds even on crafted 32 KB command lines.
- In `report.md`, text from the VM is escaped or shown as code, so a crafted file name or domain cannot become an image, a link or HTML that a Markdown viewer would load when the report is opened. A bare web address may still be shown as a clickable link by some viewers: do not click links in reports.
- Each session also has its own token, given only in the reply to the agent's hello and kept in memory. A sample that reads the agent token from disk cannot send events into the running analysis.

### Escaping the observation

A sample runs as administrator in the VM, so it can try to escape being watched rather than the VM itself. The sandbox handles:

| Escape | Handling |
|---|---|
| Starting a process without being its parent: WMI, Task Scheduler, a service, a Run key, a copy of itself | The process still joins the sample's tree: started by WmiPrvSE.exe while the tree runs, or its program or command line was written or named by the tree first. The report says how it joined. Samples 11 and 12 test this. |
| Stopping Sysmon, the agent or event logging, clearing logs | Rule "Tampering with the monitoring" (high) for such commands by the tree. The agent also reports Sysmon stopping, Sysmon's settings changing and the Security log being cleared. Sample 13 tests this. |
| Killing the agent, or a VM freeze | No event for 20 s: the run is marked "monitoring disturbed". |
| Any monitoring problem, with nothing found | Verdict **inconclusive**, never clean. |
| Waiting past the time limit | Reported as INCOMPLETE, with the processes still running. |

Not handled: a sample that fakes its parent process (PPID spoofing) without writing or naming a file first, or one that recognises the VM and does nothing. Both end as a clean verdict that only covers what was observed.

## Building the VM (done once)

1. Install Windows 10 in VirtualBox; set adapter 1 to host-only and the fixed IP 192.168.56.101.
2. On the PC, build the setup CD: `powershell -ExecutionPolicy Bypass -File guest-setup\build-cd.ps1`, and insert `host\data\guest-setup.iso` into the VM's drive.
3. In the VM, as administrator (temporarily with a NAT adapter for internet):
   - `powershell -ExecutionPolicy Bypass -File D:\setup.ps1`: Python and Sysmon
   - turn off Tamper Protection in Windows Security, then `powershell -ExecutionPolicy Bypass -File D:\update-vm.ps1` (start `main.py` on the PC first). It installs the agent (`install-agent.ps1`), prepares the clean state (`prepare-snapshot.ps1`) and shuts Windows down. Use it again after any change to the agent.
4. When the VM is off, on the PC, remove the internet adapter and the clipboard, then take the snapshot:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm "windows 10" --nic2 none --clipboard-mode disabled --drag-and-drop disabled
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot "windows 10" take ReadyForAnalysis --description "Clean state for analyses"
```

## Reset between analyses, and how it is shown

`host/analyze.py` does this for every sample, and logs each step with its time in the `steps` table:

| Step | What happens | Logged |
|---|---|---|
| `vm_before_state` | State of the VM before anything | state, current snapshot name and UUID, VM settings |
| `snapshot_restored_before` | Power off, `VBoxManage snapshot restore ReadyForAnalysis` | time taken, current snapshot **name and UUID after the restore** |
| `vm_started` | The VM boots from the clean disk | |
| `agent_connected` | The agent says hello and receives the task | computer name, Windows version |
| `sample_started` | The agent started the sample | PID, time limit |
| `collection_ended` | All processes of the sample ended, or the time limit | reason, duration, processes still running |
| `vm_after_state`, `snapshot_restored_after` | Power off and restore again: nothing of the sample survives | snapshot name and UUID |

Each report shows these steps in its "VM reset" section ("Clean start proof" on the result page). It also gives a second, independent proof from inside the VM: before the sample runs, the agent hashes every file of the test folder. The report combines these hashes into one "listing hash" and compares it with the previous analysis. If a sample renamed or encrypted the test files, the next analysis still shows the **identical** listing hash, which proves that the folder came back to its original state.
