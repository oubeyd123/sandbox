# Progress and test results

Last updated: 27 December 2026.

**How to read this.** "Simulated" means that an automated test on the host passes with made-up events or a fake VM. It shows that the logic works, not that the real VM behaves this way. Write a result in the last column only after a real run, with the analysis number and the date.

## Acceptance tests

| Test | What must happen | Simulated result | On the real VM |
|---|---|---|---|
| T1 Reset | Run B finds neither the marker file nor the login entry of run A; the base hash is unchanged | None. Samples 21 and 22 compile | not run on the real VM yet |
| T2 Attribution | A child renames 30 files: all 30 name the child, marked Descendant | Simulated: passed (`test_report.py`) | not run on the real VM yet |
| T3 Outside process | An unrelated process renames 30 files: all are Unrelated and do not affect the verdict | Simulated: passed (`test_rules.py` with 30 files, `test_report.py` with 20) | not run on the real VM yet |
| T4 Indirect launch | A scheduled task of the sample renames files: Linked, citing the evidence | Simulated: passed (`test_report.py`) | not run on the real VM yet |
| T5 PID reuse | One PID belongs to two processes: each event goes to the right one | Simulated: passed (`test_rules.py`) | not run on the real VM yet |
| T6 Time limit | The report says that the observation ended first; Inconclusive | Simulated: passed (`test_engine.py`) | not run on the real VM yet |
| T7 Benign load | An installer-like sample with its own temporary files is not Suspicious | Simulated: passed (`test_quality.py`) | not run on the real VM yet |
| T8 Repeatable report | Two reports made from one log are identical | Simulated: passed for JSON, Markdown and HTML (`test_report.py`) | not run on the real VM yet |
| T9 Collector loss | The gap is reported; the verdict is not "no threat detected" | Simulated: passed (`test_engine.py`, `test_scan.py`, `test_report.py`) | not run on the real VM yet |
| T10 Isolation | Windows shows no network adapter and only the planned devices | None | not run on the real VM yet |
| T11 Confinement | QEMU is unprivileged; AppArmor and seccomp are active | None | not run on the real VM yet |
| T12 Hostile input | Oversized, malformed and rapid events are rejected without a crash | Simulated in part: event limits (`test_api.py`), hostile names in reports (`test_report.py`) | not run on the real VM yet |
| T13 Hung VM | A frozen VM is powered off at the limit and cleaned up | Simulated: passed (`test_engine.py`) | not run on the real VM yet |
| T14 Blank run | `00_nothing` matches the saved baseline and is not Suspicious | None. The sample compiles; no baseline is saved yet | not run on the real VM yet |

## Tests of the control tool

| Test | What must happen | Simulated result | On the real VM |
|---|---|---|---|
| C3 Engine crash | After `kill -9` and a restart, the VM is gone and the run is a host error | Simulated: passed (`test_engine.py`) | not run on the real VM yet |
| C4 Force off | A frozen VM is off within 5 seconds | Simulated: the power is cut at once (`test_engine.py`); the time was not measured on a VM | not run on the real VM yet |
| C5 Early stop | The report says so; the verdict is not "no threat detected" | Simulated: passed (`test_engine.py`) | not run on the real VM yet |
| C9 Batch | Five queued samples give five reports, with a reset after each | Simulated: passed (`test_engine.py`) | not run on the real VM yet |
| C10 Refusal | A failed check refuses the start and shows the reason | Simulated: passed (`test_engine.py`) | not run on the real VM yet |

## Known limits

- The Windows image is unofficial (Ankh Tech build of Windows 10 Pro 22H2, 19045.6456).
- KVM runs have no network, so online behaviour is not seen.
- A process that fakes its parent is not detected.
- An escape from the VM onto the host is not detected. Only harmless samples may be run.
