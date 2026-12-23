# Sandbox: dynamic analysis of .exe files

Runs an unknown Windows executable in an isolated VirtualBox VM restored to a clean snapshot. It observes what the program does, attributes every event to the process that caused it, and writes a reasoned verdict with a timeline and event IDs.

## Use

On the PC, in `C:\sandbox\host`:

```powershell
.\.venv\Scripts\python main.py
```

Open http://127.0.0.1:8001:

- **New scan:** drop an `.exe`, choose the time limit, and start. A timer follows the VM reset, the Windows start and the run, then the result opens by itself.
- **Result:** verdict, findings, process tree, test-folder changes, network activity, timeline, proof of the VM reset, and the report to download.
- **History:** every scan, with search and a filter by verdict.
- **Live view:** the raw events of any session, as they arrive.

One scan runs at a time. `main.py --headless` hides the VirtualBox window.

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
| Control tool | `host/analyze.py`, `host/orchestrator.py`, `host/vm.py` (VirtualBox) |
| Collector (in the VM) | `agent/agent.py`, `agent/sysmon.py`, `agent/collector.py` |
| Host APIs | `host/agent_api.py` (agent, token), `host/dashboard_api.py` (browser, 127.0.0.1) |
| Process tree, attribution, rules | `host/rules.py` |
| Report | `host/report.py` |
| VM setup | `guest-setup/*.ps1`, `guest-setup/sysmon-config.xml` |
| Web pages | `dashboard/` (React), `host/scanner.py` (starts scans) |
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
- **Malicious:** a high-severity rule matched, such as mass renaming or deletion in the test folder, Run key, scheduled task, deleted shadow copies, Defender tampering, or code injection.
- **Suspicious:** only medium rules matched, such as mass modification, a ransom-note-like file, or an executable dropped (PyInstaller's own unpacking excluded).
- **No threat detected:** otherwise.
- Shells, network attempts and a few file changes are listed as information only, so harmless samples get no false alert.
- If the time limit ends the run while the program is still running, the report says so, with the PIDs.

## Tests

```powershell
cd host; .\.venv\Scripts\python -m unittest
cd ..\agent; ..\host\.venv\Scripts\python -m unittest
```

Without the VM, a full analysis can be simulated: run `main.py --no-vm` and start a scan (or `analyze.py sample.exe --no-vm`) and, in a second window, `simulate_vm.py --scenario ransom` (or `benign`, `audit`, `slow`).
