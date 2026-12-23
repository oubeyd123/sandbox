# Blueprint: fake internet and hiding the VM

Status: **built 23 Dec 2026**, tested on the PC (unit tests, fake internet on local ports); **not yet tested in the VM**.

What was built, and where it differs from the plan below:
- Fake internet: `host/fakenet.py` (DNS, HTTP, HTTPS with our certificate authority, other ports). It runs inside `main.py`'s process (no administrator rights) rather than as a separate process: simpler, and it still only listens on 192.168.56.1 during a scan. A request keeps 2 KB of its body as text, plus SHA-256 hashes of the whole body and of each uploaded file part.
- Rules: `download` (MEDIUM), `upload` (MEDIUM), `run_download` (HIGH), `exfil` (HIGH), `vm_check` (information only, but a clean result becomes **Inconclusive**). The VM-check rule only matches VM names (VirtualBox, VMware…) in command lines, not `systeminfo`, to avoid false positives on harmless programs.
- Scan page: "Fake internet" switch, on by default. Report and result page: a table of requests per process.
- VM: `host/hide-vm.ps1` (Dell BIOS, Samsung disk, LG CD drive, Intel network address, `-Undo`); `finish-snapshot.ps1` points the VM's gateway and DNS to the PC; `harden-pc.ps1` opens exactly the fake-internet ports; `prepare-snapshot.ps1` installs the certificate authority, makes Windows look used and renames Sysmon (`SvcHelper64`); `install-agent.ps1` renames the agent (`C:\ProgramData\UpdateHelper`, process `UpdateHelper.exe`, task `UpdateHelper`); samples now download to `C:\Users\Public\Downloads`. The agent moves the mouse during a scan but never clicks (a click could press a button in the sample's window).
- Not done, kept as limits: the CPU's hypervisor flag and VirtualBox's paravirtualization (changing them risks the old freezes), the ACPI tables, Sysmon's event log name (fixed by Sysmon), Guest Additions (kept, decided).
- Measuring: `samples/16_vm_check.exe`, which posts its results to the fake internet so they appear in the report. Its PyInstaller version needs PyInstaller (a download), not done yet.

Two additions that make samples show more of their real behavior:

| Part | Problem it solves | Effect on grading |
|---|---|---|
| A. Fake internet | Today the VM has no internet. A sample that downloads a second stage, contacts its server or sends files away fails at the first step, and the report only shows "looked up a domain". | More behavior seen in malicious samples; the report shows *what* was sent and *where*. |
| B. Hiding the VM | Some malware checks "am I in VirtualBox / a sandbox?" and then does nothing, so it looks harmless. | Fewer malicious samples wrongly called **No threats**. |

Both keep the rule that guides the whole project: **nothing a sample does may reach the real internet or the PC**, and an attack on the sandbox must never make a result look clean.

---

## Part A: Fake internet

### What it does
The VM believes it is online. Every domain it looks up "exists", every web server answers, and every connection reaches a listener. All of it is answered by a small fake-internet service on the PC that **records everything and sends nothing out**.

### Where it runs: on the PC, as its own small process
| Option | For | Against | Choice |
|---|---|---|---|
| Inside the VM (e.g. FakeNet-NG) | Catches every IP, easy redirection | The sample (as admin) can stop it or fake its log, the same problem as the agent | No |
| A second "router" VM (Linux + INetSim) | Catches traffic to hard-coded IPs too | Second VM to install, more RAM, slower start | No: the PC can't run two VMs |
| **On the PC, bound to 192.168.56.1 only** | Out of the sample's reach, logs go straight to the database, no new VM | Traffic to hard-coded IPs isn't redirected (see limits) | **Yes** |

The service is a separate Python process (`host/fakenet.py`), started by `main.py`, with no administrator rights. It listens **only** on the host-only address 192.168.56.1, never on the PC's real network.

### How the VM's traffic gets there
- **DNS:** the VM's DNS server and default gateway become 192.168.56.1, set in the VirtualBox DHCP server (`VBoxManage dhcpserver modify … --set-opt 3 / 6`) or as a static setting in the VM. Then retake the snapshot.
- **Every domain** gets the answer 192.168.56.1, so connections by name land on the fake service.
- **Hard-coded IP addresses** (no DNS) go to the gateway but are not redirected: the PC does not route. Sysmon still records the attempt (event 3), so it shows in the report as an attempt with no content. That is the main limit of this option.

### The fake services
| Service | Port | Answer | What is recorded |
|---|---|---|---|
| DNS | 53/udp | Every name gets 192.168.56.1 | Name, type, time |
| HTTP | 80 | A small fixed page, or a fixed harmless file when the path ends in `.exe`, `.dll`, `.ps1`… | Method, host, path, User-Agent, headers, first 64 KB of the body, SHA-256 of the whole body |
| HTTPS | 443 | TLS with a sandbox certificate | The domain from the TLS hello (SNI) even when the handshake fails; full request when it succeeds |
| Any other TCP port | a chosen list (21, 25, 4444, 8080, 8443…) | Accepts, waits, closes | Port and the first 4 KB sent |

**HTTPS note:** our own certificate authority goes into the VM's trusted store (in `prepare-snapshot.ps1`), so Windows programs accept it. Python programs, including **PyInstaller** ones, usually carry their own list of trusted authorities and will refuse it. The domain is still recorded from the TLS hello, so the report shows where it tried to go.

**The fake "downloaded file"** is a harmless fixed program that only writes one marker file. If the sample downloads and runs a "second stage", we see that in the process tree, and nothing dangerous runs.

### Recording: who sent what
- Every request becomes an event in the scan's database, written **by the PC**, not received from the VM, so the sample can't fake or delete it. New event kinds: `fake_dns`, `fake_http`, `fake_tls`, `fake_tcp`.
- **Matching a request to a process:** Sysmon's connection event (event 3) in the VM gives the source port and process; the fake service sees the same source port. Same port within a few seconds = same connection, so each request is attributed to a PID in the tree.
- **Exfiltration check:** if a request body contains a file from the test folder (matching SHA-256 or size and first bytes from the baseline), that is "sent files from the test folder away".

### New detection rules (kept cautious because of false positives)
| Rule | Severity | When |
|---|---|---|
| Downloads a program | MEDIUM | The tree fetched a URL ending in an executable type, or got the fake program |
| Runs what it downloaded | HIGH | A process started from a file the tree downloaded |
| Sends test-folder files away | HIGH | A request body matches a test-folder file |
| Uploads data | MEDIUM | A POST/PUT larger than 10 KB |
| Contacts the internet | INFO | Any fake-internet request (replaces today's "Network attempt") |

Harmless programs often check for updates or send telemetry, so **simply contacting a server is never above INFO**.

### Security of the fake service (it faces the sample)
- Plain Python only, no parsing beyond the minimum: DNS question, HTTP request line and headers, TLS hello for SNI.
- Limits: 64 KB kept per request, 1 MB read at most, 10 s per connection, 200 connections at once, 20 000 records per scan (more are counted, not stored, and the report says so).
- Text from the VM goes through the same cleaning as agent events (control characters → `?`, Markdown escaped in `report.md`).
- `harden-pc.ps1` gets allow rules for exactly these ports, **from 192.168.56.101 only, to 192.168.56.1 only**. The "block everything else" rules stay.
- The service never connects anywhere itself.

### Dashboard and report
- Scan page: a switch **"Fake internet"** next to "Run as administrator", **on by default** (decided 23 Dec 2026). Turned off, the VM has no network at all, as today.
- Result page: the Network section lists, per process, the domains, URLs, uploads and downloads, with the exfiltration finding highlighted.
- `report.md` / `report.json`: the same tables, with event numbers.

### Steps
1. `fakenet.py`: DNS + HTTP + catch-all TCP, with limits, writing events to the database.
2. Wiring: start/stop with each scan, events tied to the current analysis.
3. VM: DNS and gateway settings, our certificate authority, retake the snapshot (new setup CD).
4. Matching connections to processes; exfiltration check; new rules.
5. HTTPS (certificate, SNI).
6. Dashboard switch, result page, report.
7. `harden-pc.ps1` allow rules.
8. Tests: unit tests per service; a sample `14_downloader.exe` that downloads and runs a "second stage"; `15_exfil.exe` that posts a test-folder file; scan `07` and `08` again to check they stay **No threats**.

### Limits to write in the final report
- Hard-coded IP addresses: attempt recorded, content not.
- HTTPS from programs with their own trusted list (most Python programs): domain recorded, content not.
- A sample can tell the internet is fake (e.g. a page that never changes). That's the same trade-off every sandbox makes.

---

## Part B: Hiding the VM

### What malware checks
| Where it looks | What it finds in our VM today |
|---|---|
| BIOS and hardware names (WMI `Win32_ComputerSystem`, `Win32_BIOS`, registry `HARDWARE\Description\System`) | "innotek GmbH", "VirtualBox", "VBOX" |
| Disk and CD names | "VBOX HARDDISK", "VBOX CD-ROM" |
| Network card address | Starts with `08:00:27` (VirtualBox's own range) |
| PCI devices | Vendor `80EE` (VirtualBox) |
| Guest Additions | Drivers `VBoxGuest.sys`, `VBoxMouse.sys`…, processes `VBoxService.exe`, `VBoxTray.exe`, registry keys under `Oracle\VirtualBox Guest Additions` |
| CPU | The "hypervisor present" flag and the name "VBoxVBoxVBox" |
| Timing | Some instructions are slower in a VM |
| Size of the machine | 2 CPUs, 4 GB RAM, a small disk |
| Signs of a real user | Few files, no browser history, no recent documents, a mouse that never moves |
| Uptime | Each scan starts from a cold boot, so Windows has been up for 1–2 minutes |
| Our own tools | `pythonw.exe` running from `C:\sandbox`, the Sysmon service, a folder called `C:\TestData` |

### What we change, from cheapest to most work
**1. VirtualBox settings (on the PC, `VBoxManage`, VM powered off).**
- BIOS/system names: `setextradata … VBoxInternal/Devices/pcbios/0/Config/DmiSystemVendor`, `DmiSystemProduct`, `DmiBIOSVendor`, `DmiBIOSVersion`, `DmiSystemSerial`, `DmiBoardVendor`, `DmiBoardProduct` → names of a real PC model.
- Disk: `VBoxInternal/Devices/ahci/0/Config/Port0/ModelNumber`, `SerialNumber`, `FirmwareRevision` → a real disk model.
- CD drive: the ATAPI vendor and product names, same way.
- Network card: `modifyvm --macaddress1` with a real manufacturer's range (e.g. Intel).
- CPU: test `paravirt-provider none` and hiding the hypervisor flag. These are less well documented, so check that the VM still boots and stays stable.
- Size: 4 CPUs if the PC allows, and a larger disk on the next rebuild (malware sometimes checks for less than 60–80 GB).

**2. ~~Remove Guest Additions~~ — decided 23 Dec 2026: Guest Additions stay installed.** Their drivers, processes and registry keys remain a clear sign of VirtualBox, so a sample that checks for them can still tell; the "checks for a VM" rule and the Inconclusive reason below cover that case. Their risky features (clipboard, drag and drop, shared folders) stay off. What removing them would have done: This removes all the VBox drivers, processes and registry keys at once. Nothing in the sandbox needs them (no shared folders, no clipboard, `vm.py` doesn't use guest properties). The cost is no automatic screen resizing, so the resolution is set once (e.g. 1920×1080).

**3. Make the VM look used** (`prepare-snapshot.ps1`): a normal computer and user name (no "sandbox", "test", "vm"), documents and pictures in the user folders, a few recent files, browser history, a few installed programs, a desktop wallpaper.

**4. Hide our own tools.**
- The agent: move it from `C:\sandbox\agent` to a neutral folder and run it under a neutral process name (the agent built as one `.exe`).
- Sysmon: install it with a renamed driver and service (Sysmon supports this). `SensorCheck` and the tampering rules then read the name from the config instead of `Sysmon64`.
- Test folder: use the user's own `Documents` folder (with realistic files) instead of `C:\TestData`. The teacher's "test folder" requirement is unchanged, only the place.

**5. Behave like a user** (the agent, during the scan): move the mouse now and then, a click on an empty area, after a random first wait. Many samples wait for "real user activity" before doing anything.

**6. Uptime:** the cold boot gives 1–2 minutes of uptime. Options: (a) accept it and note it as a limit; (b) a snapshot taken after Windows has run for a while (a "saved" snapshot), which needs `vm.py` to accept a saved state on restore. That's the error we had before, so it would be a deliberate change. Recommendation: (a) first.

### Seeing evasion when it happens
Hiding is never perfect, so the report should also say when a sample *looks for* a VM:
- New rule **"Checks for a VM or sandbox"** (LOW/MEDIUM): command lines like `wmic computersystem get model`, `systeminfo`, `wmic bios`, PowerShell `Get-WmiObject Win32_BIOS`, `reg query` on VirtualBox keys. Sysmon records command lines, not registry reads, so checks done inside the program itself stay invisible.
- **Verdict:** if a sample checked for a VM and then ended without doing anything, the verdict becomes **Inconclusive** with the reason "checked for a VM, then did nothing", instead of **No threats**.

### How to measure it
Free VM-detection test programs (pafish, al-khaser) list every check they pass or fail. Running one before and after gives a score for the report. They are downloads from GitHub, so **you decide whether to use them**. Without them, we write our own small check program (`16_vm_check.exe`) covering the table above.

### Steps
1. VirtualBox settings script (`host/hide-vm.ps1`, VM powered off, has `-Undo`).
2. ~~Remove Guest Additions~~ (decided: they stay).
3. "Used computer" setup in `prepare-snapshot.ps1`.
4. Agent and Sysmon renamed; test folder in Documents.
5. Mouse activity in the agent.
6. "Checks for a VM" rule and the Inconclusive reason.
7. Measure with `16_vm_check.exe` (or pafish if you agree); retake the snapshot; scan all samples again to check nothing broke.

### Risks
- Wrong BIOS or CPU settings can stop the VM from booting. Each change is tested alone, and `-Undo` restores the old values.
- Moving the test folder and renaming the agent touch many files. That's done in one step, with all tests rerun.
- Every change to the VM needs a new setup CD and a new `ReadyForAnalysis` snapshot.

---

## Order and effort
| Order | Work | Size |
|---|---|---|
| 1 | B1: VirtualBox settings (Guest Additions stay) | small |
| 2 | A1–A3: fake DNS + HTTP + catch-all, VM network settings | medium |
| 3 | A4 + A6: attribution, new rules, dashboard and report | medium |
| 4 | B3–B6: used computer, renamed tools, mouse, VM-check rule | medium |
| 5 | A5: HTTPS | small |
| 6 | Samples 14–16, full rescan of every sample, results table | medium |

B1 comes first: cheap, and it doesn't depend on anything else.

## Decisions needed before building
1. ~~Fake internet on or off by default?~~ **Decided: on by default.**
2. ~~Second router VM for hard-coded IPs?~~ **Decided: no.** The PC can't run a second VM; the limit is accepted and goes in the final report.
3. ~~pafish / al-khaser?~~ **Decided: our own check program** (`16_vm_check`).
4. ~~Uptime?~~ **Decided: keep the cold boot**; short uptime is a known limit.
5. ~~Test folder?~~ **Decided: kept at `C:\TestData`.**
