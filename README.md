# Fennec: dynamic analysis of .exe files

Runs an unknown Windows program in an isolated, throwaway virtual machine, records what each process does, attributes every event to the process that caused it, and writes a reasoned verdict that cites event numbers.

The main setup is **KVM on Linux**: every scan starts from the same sealed Windows disk with an empty overlay, the sample goes in on a read-only disc, events come out through a serial port, and the VM has no network card. VirtualBox on Windows remains as the older alternative.

**State on 27 December 2026:** working on the real KVM VM. All 27 test samples were scanned in it. [PROGRESS.md](PROGRESS.md) lists every acceptance test with its real and simulated result, and [docs/results](docs/results/) holds example reports.

**Only analyze harmless samples.** Fennec does not detect an escape from the VM.

## Use

Prepare the VM once, see [docs/kvm.md](docs/kvm.md). Then:

```bash
cd host
.venv/bin/python main.py
```

Open http://127.0.0.1:8001 and choose **KVM** under "Virtual machine":

- **New scan:** drop an `.exe`, choose the time limit, and start. A timer follows the VM reset, the Windows start and the run, then the result opens by itself.
- **Result:** the verdict in one plain sentence, six areas showing what the program touched, and the story of what happened step by step with real examples. Tabs hold every file change, internet request and event, and the proof of the VM reset. The report can be downloaded. The wording is in [story.py](host/story.py).
- **History:** every scan, with search and a filter by verdict.
- **Live view:** the raw events of any session, as they arrive.

One scan runs at a time; more files wait in a queue, which is kept on disk. After a restart or **Force off** the queue waits until you press "Start the queue".

- **Stop and report** ends the observation, waits 5 s for events on their way, and reports. **Force off** cuts the VM's power at once. Neither can give "no threat detected".
- With KVM, the VM is switched off 420 s after it started, whatever it is doing, so the time limit is at most 5 min.
- With KVM, a scan is refused if the VM is not isolated. With either hypervisor, scans are refused after a reset that failed, until "Check again" works.
- On Linux, Fennec keeps the PC awake during a scan.

`main.py --headless` hides the VM window. `--vm kvm|virtualbox` chooses the hypervisor.

### From the command line

Stop `main.py` first, then:

```bash
.venv/bin/python analyze.py --vm kvm /path/to/unknown.exe
```

Options: `--timeout 120` (seconds), `--headless`, `--keep-vm` (leave the VM running to inspect it). On Windows, write `.\.venv\Scripts\python` instead of `.venv/bin/python`.

While it runs, http://127.0.0.1:8001 shows the process tree and events live. At the end it writes, in `host/data/reports/<id>/`:

- `report.html`: the report to read. One file, without scripts, that loads nothing from elsewhere
- `report.md`: the report as text
- `report.json`: the complete data, for tools

To rebuild a report from the stored events (it comes out identical):

```bash
.venv/bin/python report.py <id>
```

## Parts

| Part | Files |
|---|---|
| Control tool | `host/analyze.py`, `host/orchestrator.py`, `host/vm_kvm.py` (KVM), `host/vm.py` (VirtualBox), `host/vms.py` (the choice) |
| VM definition and setup (KVM) | `host/kvm/` |
| Collector (in the VM) | `agent/` |
| Way in and out (KVM) | read-only job disc in, serial port out: `host/receiver.py` |
| Host APIs | `host/dashboard_api.py` (browser, 127.0.0.1), `host/agent_api.py` (agent of the VirtualBox VM, token) |
| Process tree, attribution, rules | `host/rules.py`, `host/families.py` |
| Report | `host/report.py`, `host/report_html.py`, `host/story.py` |
| Windows setup | `guest-setup/*.ps1`, `guest-setup/sysmon-config.xml` |
| Web pages | `dashboard/` (React), `host/scanner.py` (starts scans, queue) |
| Harmless test programs | `samples/` |

Documents:

- [docs/kvm.md](docs/kvm.md): how a KVM scan works, and how to prepare the VM
- [docs/vm-configuration.md](docs/vm-configuration.md): VM configuration, isolation, and the reset between analyses
- [docs/reset-demonstration.md](docs/reset-demonstration.md): the demonstration that the VM is reset between two analyses
- [docs/audit-case.md](docs/audit-case.md): attribution, the PID 100/110/900 case, and how a time-limited run is reported
- [PROGRESS.md](PROGRESS.md): test results, simulated and real

## What is collected

| What | Source | Process known? |
|---|---|---|
| Process creation and end | Sysmon events 1, 5 | yes (PID, parent, GUID) |
| File created or deleted | Sysmon 11, 23 | yes |
| File renamed or modified in the test folder | folder watcher + Windows audit event 4663 | yes, by pairing them |
| Registry, connection attempts, DNS, remote threads | Sysmon 12–14, 3, 22, 8 | yes |
| Test folder contents before the run | agent (SHA-256 of each file) | – |

## Verdict

- Only events of the **sample's process tree** count. The tree starts at the process the agent started. It includes its descendants, and processes tied to it by a recorded event: an injection, or a start through WMI, a scheduled task, a service or a file it wrote.
- The report names the actual process behind each event and its relationship to the sample: **Sample**, **Descendant**, **Linked** (with the event that shows it), **Unrelated**, or **Unknown** when events are missing.
- **Malicious:** a high-severity rule matched, such as mass renaming with new extensions or mass deletion in the test folder, deleted shadow copies, Defender tampering, or code injection. Also some medium findings together: two ways of starting again by itself, a dropped or downloaded program plus one of them, or many changed or renamed files plus a ransom note.
- **Suspicious:** only medium rules matched, such as one Run key, scheduled task or Startup entry, mass modification, mass renaming that keeps the extensions, several original files renamed or deleted, a ransom note, or an executable dropped (PyInstaller's own unpacking excluded).
- **Inconclusive:** nothing matched, but Fennec could not see everything: the run was cut short, the monitoring was disturbed, events were lost, files changed without a known process, the program looked for a VM, or domain lookups got no answer although the fake internet (VirtualBox) was on. In a VM without a network, a failed lookup is normal and does not count.
- **No threat detected:** nothing matched, and no gap in the observation was recorded.
- Three different medium findings together are also malicious.
- [families.py](host/families.py) holds what each malware family does: password stealers, backdoors, trojans, fileless scripts, worms, miners, wipers and adware. [test_families.py](host/test_families.py) and [test_quality.py](host/test_quality.py) hold labelled harmless and harmful programs. Add a wrong verdict there first, then change the rule.
- Only files that were in the test folder **before** the run count for mass renaming, deletion and modification. What a program does with its own new files does not.
- Shells, network attempts and a few file changes are listed as information only, to avoid false alerts on harmless samples.
- If the time limit ends the run while the program is still running, the report says so, with the PIDs.

## Manual session

Start samples yourself in the VM and watch the scan live (KVM only):

1. Compile the samples once: `bash samples/build.sh`. Start Fennec with `main.py`, without `--headless`.
2. On the **New scan** page, click **Open the VM**. The VM's window opens with a menu of nine harmless samples after about half a minute, and the page changes to the Live view.
3. Click a sample or press its number. The processes, files and detections appear on the page as they happen.
4. Close the menu to end the scan and get the report. The limit is 5 minutes.

Start samples only from the menu: programs opened elsewhere in the VM are not part of the sample's tree and are reported as unrelated. The report judges the whole session, so its verdict is that of the worst sample you started. The menu and the samples are on the read-only job disc, and nothing is sent into the running VM except your own mouse and keyboard.

## Threat level

Besides the verdict, every finished scan is ranked by how bad the behaviour was. The rules are in [threat.py](host/threat.py). The level is in the reports, on the result page and in the History, which can be sorted by it.

| Level | When | Real example |
|---|---|---|
| **4 Critical threat** | Malicious, with files destroyed or made unusable, backups removed, passwords or files stolen, or spreading; or two different high-severity findings | `01_ransomware_like`, `19_stealer`, `20_backdoor` |
| **3 High threat** | Any other malicious program | `03_persistence` |
| **2 Moderate threat** | Suspicious, with several findings or many files altered | `06_mass_edit` |
| **1 Soft threat** | Suspicious, with one finding that harmless programs can cause too | `04_dropper` |
| No threat | No threat detected | `07_harmless_report` |
| Not ranked | Inconclusive. This does not mean harmless | `09_runs_too_long` |

The level never changes the verdict. It ranks what was seen in that run, so a program that hid its behaviour or needed a network can be worse than its level.

## Test samples

How to build them, and the expected and the real verdict of each, is in [samples/README.md](samples/README.md). All but `00_nothing`, which does nothing, refuse to run anywhere but the lab VM. `17`–`20` chain several behaviours, to exercise many findings at once:

| Sample | What it imitates | Main findings |
|---|---|---|
| `17_ransomware_full` | Full ransomware chain | Backups/repair off, Defender tampering, mass renaming, ransom note, Run key |
| `18_tree_escape` | Leaves its own process tree | Mass renaming via WMI child, masquerades as `svchost.exe`, scheduled task, dropped & disguised files |
| `19_stealer` | Information stealer | Password theft, Wi-Fi passwords, studies the PC, hidden script, file sent out (VirtualBox only) |
| `20_backdoor` | Opens the PC up | New admin account, service install, firewall off, hosts redirect, downloads & runs a second stage (VirtualBox only) |

Run `17` and `20` as administrator for the full effect; `18` and `19` work as a normal user. `20` switches the VM firewall off and rewrites the hosts file; the next reset undoes both.

## Tests

```bash
cd host && .venv/bin/python -m unittest
```

`agent/test_channel.py` runs anywhere; the agent's other tests need Windows.

Without a VM, a full analysis can be simulated: run `main.py --no-vm` and start a scan (or `analyze.py sample.exe --no-vm`) and, in a second window, `simulate_vm.py --scenario ransom` (or `benign`, `audit`, `slow`).
