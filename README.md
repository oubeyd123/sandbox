# Sandbox: dynamic analysis of .exe files

Runs an unknown Windows executable in an isolated VM (VirtualBox, or KVM on Linux) restored to a clean snapshot. It observes what the program does, attributes every event to the process that caused it, and writes a reasoned verdict with a timeline and event IDs.

## Use

On the PC, in `C:\sandbox\host`:

```powershell
.\.venv\Scripts\python main.py
```

Open http://127.0.0.1:8001:

- **New scan:** drop an `.exe`, choose the time limit, and start. A timer follows the VM reset, the Windows start and the run, then the result opens by itself.
- **Result:** the verdict in one plain sentence, six areas showing what the program touched, and the story of what happened step by step with real examples. Tabs hold every file change, internet request and event, and the proof of the VM reset. The report can be downloaded. The wording is in [story.py](host/story.py).
- **History:** every scan, with search and a filter by verdict.
- **Live view:** the raw events of any session, as they arrive.

One scan runs at a time; more files wait in a queue, which is kept on disk. After a restart or **Force off** the queue waits until you press "Start the queue".

- **Stop and report** ends the observation, waits 5 s for events on their way, and reports. **Force off** cuts the VM's power at once. Neither can give "no threat detected".
- With KVM, the VM is switched off 420 s after it started, whatever it is doing, so the time limit is at most 5 min.
- With KVM, a scan is refused if the VM is not isolated. With either hypervisor, scans are refused after a reset that failed, until "Check again" works.
- On Linux, Fennec keeps the PC awake during a scan.

`main.py --headless` hides the VM window. "Virtual machine" on the page (or `--vm virtualbox|kvm`) chooses the hypervisor; KVM needs Linux, see [docs/kvm.md](docs/kvm.md).

### From the command line

Stop `main.py` first, then:

```powershell
.\.venv\Scripts\python analyze.py C:\path\to\unknown.exe
```

Options: `--timeout 120` (seconds), `--test-folder C:\TestData`, `--headless`, `--keep-vm` (leave the VM running to inspect it).

While it runs, http://127.0.0.1:8001 shows the process tree and events live. At the end it writes:

- `host\data\reports\<id>\report.md`: the report to read
- `host\data\reports\<id>\report.json`: the same, complete, for tools

To rebuild a report from the stored events (it comes out identical):

```powershell
.\.venv\Scripts\python report.py <id>
```

## Parts

| Part | Files |
|---|---|
| Control tool | `host/analyze.py`, `host/orchestrator.py`, `host/vm.py` (VirtualBox), `host/vm_kvm.py` (KVM), `host/vms.py` (the choice) |
| Collector (in the VM) | `agent/agent.py`, `agent/sysmon.py`, `agent/collector.py` |
| Host APIs | `host/agent_api.py` (agent, token), `host/dashboard_api.py` (browser, 127.0.0.1) |
| Process tree, attribution, rules | `host/rules.py` |
| Report | `host/report.py` |
| VM setup | `guest-setup/*.ps1`, `guest-setup/sysmon-config.xml` |
| Web pages | `dashboard/` (React), `host/scanner.py` (starts scans, queue) |
| Check of `win10-lite` (Linux) | `host/kvm/check-win10.sh`, `host/kvm/check_win10.py`, `guest-setup/check/` |
| Harmless test programs | `samples/` |

Documents:

- [docs/vm-configuration.md](docs/vm-configuration.md): VM configuration, isolation, and the reset between analyses
- [docs/audit-case.md](docs/audit-case.md): attribution, the PID 100/110/900 case, and how a time-limited run is reported

## What is collected

| What | Source | Process known? |
|---|---|---|
| Process creation and end | Sysmon events 1, 5 | yes (PID, parent, GUID) |
| File created or deleted | Sysmon 11, 23 | yes |
| File renamed or modified in the test folder | folder watcher + Windows audit event 4663 | yes, by pairing them |
| Registry, network, DNS, remote threads | Sysmon 12–14, 3, 22, 8 | yes |
| Test folder contents before the run | agent (SHA-256 of each file) | – |

## Verdict

- Only events of the **sample's process tree** count. The tree starts at the process the agent started, and includes its descendants and any process the tree injected into.
- **Malicious:** a high-severity rule matched, such as mass renaming or deletion in the test folder, deleted shadow copies, Defender tampering, or code injection. Also some medium findings together: two ways of starting again by itself, a dropped or downloaded program plus one of them, or many changed files plus a ransom note.
- **Suspicious:** only medium rules matched, such as one Run key, scheduled task or Startup entry, mass modification, several original files renamed or deleted, a ransom note, or an executable dropped (PyInstaller's own unpacking excluded).
- **Inconclusive:** nothing matched, but Fennec could not see everything: the monitoring was disturbed, events were lost, files changed without a known process, domain lookups got no answer, or the program looked for a VM.
- **No threat detected:** nothing matched and nothing was hidden from view.
- Three different medium findings together are also malicious.
- [families.py](host/families.py) holds what each malware family does: password stealers, backdoors, trojans, fileless scripts, worms, miners, wipers and adware. [test_families.py](host/test_families.py) and [test_quality.py](host/test_quality.py) hold labelled harmless and harmful programs. Add a wrong verdict there first, then change the rule.
- Only files that were in the test folder **before** the run count for mass renaming, deletion and modification. What a program does with its own new files does not.
- Shells, network attempts and a few file changes are listed as information only, so harmless samples get no false alert.
- If the time limit ends the run while the program is still running, the report says so, with the PIDs.

## Test samples

Build with `powershell -ExecutionPolicy Bypass -File samples\build.ps1` (inside the VM). They refuse
to run anywhere but the lab VM and only touch `C:\TestData` plus a few entries the VM reset removes.
`01`–`16` each show one behaviour; `17`–`20` chain several, to exercise many findings at once:

| Sample | What it imitates | Main findings |
|---|---|---|
| `17_ransomware_full` | Full ransomware chain | Backups/repair off, Defender tampering, mass renaming, ransom note, Run key |
| `18_tree_escape` | Leaves its own process tree | Mass renaming via WMI child, masquerades as `svchost.exe`, scheduled task, dropped & disguised files |
| `19_stealer` | Information stealer | Password theft, Wi-Fi passwords, studies the PC, hidden script, file sent out |
| `20_backdoor` | Opens the PC up | New admin account, service install, firewall off, hosts redirect, downloads & runs a second stage |

Run `17` and `20` as administrator for the full effect; `18` and `19` work as a normal user. `20`
switches the VM firewall off and rewrites the hosts file — both are undone by the next snapshot reset.

## Tests

```powershell
cd host; .\.venv\Scripts\python -m unittest
cd ..\agent; ..\host\.venv\Scripts\python -m unittest
```

Without the VM, a full analysis can be simulated: run `main.py --no-vm` and start a scan (or `analyze.py sample.exe --no-vm`) and, in a second window, `simulate_vm.py --scenario ransom` (or `benign`, `audit`, `slow`).
