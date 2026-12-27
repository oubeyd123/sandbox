# Progress and test results

Last updated: 27 December 2026.

**How to read this.** "Simulated" means that an automated test on the host passes with made-up events or a fake VM. It shows that the logic works, not that the real VM behaves this way. The last column holds real runs in the KVM VM, all on 27 December 2026, with their analysis numbers. The reports of the main ones are in [docs/results](docs/results/).

## Acceptance tests

| Test | What must happen | Simulated result | On the real VM |
|---|---|---|---|
| T1 Reset | Run B finds neither the marker file nor the login entry of run A; the base hash is unchanged | None | **Passed.** Runs 8 and 9, see [the demonstration](docs/reset-demonstration.md) |
| T2 Attribution | A child renames 30 files: all 30 name the child, marked Descendant | Simulated: passed (`test_report.py`) | **Passed.** Run 15: 30 of 30 renames name the child, PID 3860, Descendant. Run 7: 19 of 19 by the child |
| T3 Outside process | An unrelated process renames 30 files: all are Unrelated and do not affect the verdict | Simulated: passed (`test_rules.py` with 30 files, `test_report.py` with 20) | **Passed** with the 20 files in the folder. Run 35: 20 of 20 renames by `powershell.exe` PID 3980, Unrelated; verdict no threat detected. A first try (run 17) was inconclusive: the sample had ended before the renames were fully recorded |
| T4 Indirect launch | A scheduled task of the sample renames files: Linked, citing the evidence | Simulated: passed (`test_report.py`) | **Passed.** Run 22 (scheduled task): Linked, citing #9803. Run 13 (WMI): Linked |
| T5 PID reuse | One PID belongs to two processes: each event goes to the right one | Simulated: passed (`test_rules.py`) | Not provoked on the real VM |
| T6 Time limit | The report says that the observation ended first; Inconclusive | Simulated: passed (`test_engine.py`) | **Passed.** Run 16: inconclusive, PID 3856 listed as still running |
| T7 Benign load | An installer-like sample with its own temporary files is not Suspicious | Simulated: passed (`test_quality.py`) | **Passed.** Run 46 (`25_harmless_installer`): no threat detected |
| T8 Repeatable report | Two reports made from one log are identical | Simulated: passed for JSON, Markdown and HTML (`test_report.py`) | **Passed.** Run 22 rebuilt: JSON, Markdown and HTML have the same SHA-256 |
| T9 Collector loss | The gap is reported; the verdict is not "no threat detected" | Simulated: passed (`test_engine.py`, `test_scan.py`, `test_report.py`, `test_receiver.py`) | **Passed.** Run 51 (`26_stops_agent`, as administrator) killed the agent: the report says that the agent stopped reporting, and the verdict is inconclusive. Stopping Sysmon itself failed, even as administrator with its real name (run 49) |
| T10 Isolation | Windows shows no network adapter and only the planned devices | None | **Passed from the host side.** The running VM has no network card; its PCI devices are the host bridge, VGA, ISA bridge, SATA and SMBus. Not listed from inside Windows |
| T11 Confinement | QEMU is unprivileged; AppArmor and seccomp are active | None | **Passed.** uid 64055, no capabilities, seccomp filter on (2), AppArmor profile in enforce mode |
| T12 Hostile input | Oversized, malformed and rapid events are rejected without a crash | Simulated: passed (`test_receiver.py`, `test_api.py`; hostile names in `test_report.py`) | Not run on the real VM |
| T13 Hung VM | A frozen VM is powered off at the limit and cleaned up | Simulated: passed (`test_engine.py`) | **Passed.** Run 52, frozen before the sample started: powered off 420 s after the VM started (21:50:13 to 21:57:13 UTC) and cleaned up; inconclusive. Run 50, frozen after the start: ended by its own time limit of 300 s, also inconclusive |
| T14 Blank run | `00_nothing` matches the saved baseline and is not Suspicious | None | **Passed.** Runs 10 and 31 to 34: no threat detected, no change in the test folder. Background processes below |

## Tests of the control tool

| Test | What must happen | Simulated result | On the real VM |
|---|---|---|---|
| C3 Engine crash | After `kill -9` and a restart, the VM is gone and the run is a host error | Simulated: passed (`test_engine.py`) | **Passed.** After `kill -9` the VM was still on; after the restart it was gone, its folder deleted, the run marked host error and inconclusive |
| C4 Force off | A frozen VM is off within 5 seconds | Simulated: the power is cut at once (`test_engine.py`); the time was not measured on a VM | **Passed.** A suspended VM was off 0.45 s after the request |
| C5 Early stop | The report says so; the verdict is not "no threat detected" | Simulated: passed (`test_engine.py`) | **Passed.** Stopped after 7.1 s: inconclusive, and the report says who stopped it |
| C9 Batch | Five queued samples give five reports, with a reset after each | Simulated: passed (`test_engine.py`) | **Passed.** Runs 37 to 41: five reports, a reset before and after each, 267 s in all |
| C10 Refusal | A failed check refuses the start and shows the reason | Simulated: passed (`test_engine.py`) | **Passed.** With a record that does not match the base, the start was refused: "The base disk has changed since it was sealed" |

## The Windows check (step 1)

On a throwaway copy of `win10-lite`; full output in [step1-check.txt](docs/results/step1-check.txt). Sysmon 15.31 installs and runs although Microsoft lists Windows 11 as its minimum client; 10 of 10 renames gave the old name, the new name and the right process; COM1 carried 121 KB/s without loss.

## Serial link

Runs 6 to 35: 20,106 lines, 6.5 MB. **None missing, repeated or unreadable.**

## Baseline: what Windows does by itself

Processes that started during the five blank runs, besides the sample and its console:

| Process | Seen in |
|---|---|
| `svchost.exe`, `RuntimeBroker.exe`, `BackgroundTransferHost.exe`, `GameBar.exe`, `GameBarFTServer.exe` | 1 run of 5 each |

None of them touched the test folder. The baseline explains background activity; it never hides an event or excuses a process of the sample's tree.

## Found on the real VM and corrected

1. **Samples did not start with reduced rights** (exit code 0xC0000142), and the report still said "no threat detected". The restricted token gave new objects to Administrators only. Corrected in `agent/collector.py`. In addition, a program that Windows could not start is now inconclusive (`host/report.py`).
2. **Defender stayed on** although Windows Security showed it as off, because of Tamper Protection. The preparation now includes turning that off by hand.
3. Microsoft's Sysmon archive now holds `sysmon64.exe` in lower case, which stopped the check script.

## Threat level

Added after the runs above (version 1.6.0) and computed from their stored findings, so no scan had to be repeated. The example reports in [docs/results](docs/results/) were rebuilt to show it; their verdicts are unchanged.

## Manual session

Tried on the real VM on 27 December 2026: `07`, `06` and `05` were started from the menu. The Live view changed from "No threats so far" to Malicious during the run, each finding named the process that caused it, and all of them were descendants of the menu. Closing the menu ended the scan after 99 s.

## Known limits

- The Windows image is unofficial (Ankh Tech build of Windows 10 Pro 22H2, 19045.6456).
- KVM runs have no network, so online behaviour is not seen.
- A process that fakes its parent is not detected.
- Possible false alerts, not seen in any scan so far: a process that WMI starts by chance during a run is linked to the sample; and a harmless program that renames many of the original files and also writes a `README.txt` is rated malicious, because that looks like a ransom note.
- An escape from the VM onto the host is not detected. Only harmless samples may be run.
