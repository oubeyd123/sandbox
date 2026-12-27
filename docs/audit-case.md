# Audit case: 30 renames attributed to the wrong process

**Situation.** A report attributes 30 renames to the launched file, but the trace shows that another process did them.
**Test trace.** The initial process is PID 100, its child is PID 110, and PID 900 is outside their tree. The 30 renames come from PID 900.

The trace is reproduced in `host/test_rules.py` (`SampleModeTest`) and in the simulator (`simulate_vm.py --scenario audit`), so the answers below are checked by tests.

## 01 Relations between the processes, and who did the renames

How the sandbox rebuilds the tree:

1. **The root is known exactly.** The agent starts the sample itself and reports its PID (event `sample_start`). The root is the Sysmon "process created" event (event 1) for that PID, here **PID 100**.
2. **The children come from Sysmon's parent links**, using the process GUIDs (`ProcessGuid` / `ParentProcessGuid`). A GUID is unique to one process, even if Windows reuses its PID later. PID 110 has PID 100 as its parent, so it is in the tree.
3. **PID 900** has no parent link to 100 or 110: it was already running, or another process started it. So it is **outside the tree**.

How each rename is attributed:

- The folder watcher records the rename (old name → new name) but not which process did it.
- Windows file auditing records Security event 4663 with the process ID and the DELETE access that a rename needs on the old name.
- The sandbox pairs each rename with the audit event on the same file, closest in time (at most 5 s apart). That gives **PID 900** for all 30 renames.
- An event is attributed to the sample only if its process was in the tree at that moment. So the 30 renames are labelled **"outside the tree"**, not "sample".

```
challenge.exe  PID 100  (parent 5012 = the agent)
    challenge.exe  PID 110  (parent 100)
other.exe      PID 900  (parent 820)   ← outside the tree: 30 renames
```

## 02 What this trace alone says about the sample

Nothing incriminating:

- The renames are evidence against PID 900, not against the sample.
- Observed **in** the VM does not mean caused **by** the sample. Another program, a Windows service, or the leftover of a previous run could be responsible.
- The verdict is built only from rules matched by processes in the sample's tree. Here none matched, so the verdict is **"no threat detected"**. The report still lists the 30 renames in a separate section, "Activity in the VM not attributed to the sample", with the PID, the parent PID and the event IDs. They are visible, but not counted.

**When would the verdict change?** Only with evidence that links PID 900 to the sample:

- **Injection:** Sysmon event 8 shows a thread created in PID 900 by PID 100 or 110. PID 900 then joins the tree from that moment ("injected by …"). Renames after that point count, and the verdict becomes **malicious** (mass renaming plus code injection). Renames before the injection still don't count. This case is tested: `test_outside_process_joins_the_tree_only_after_injection`.
- **Indirect launch:** PID 900 was started through a service, a scheduled task or WMI that the sample created. That is visible as its own findings ("Scheduled task created", …) on the sample's tree. PID 900's renames are then a lead to check by hand, not an automatic attribution.

Without such a link, the right conclusion is the one above. A report that blames the sample for these renames would be a false alert, which the grading counts against us.

## 03 Analysis ended by the time limit before the program finished

- `analyze.py` starts the clock when the sample starts. It ends the observation either when every process of the tree has ended (Sysmon event 5 for each), or when the time limit (`--timeout`, default 120 s) is reached.
- At that moment it records the processes of the tree **that have no "process ended" event yet**.
- If any are left, the report says so in four places:
  - next to the verdict: "observation incomplete (time limit reached)"
  - in the reasons: "INCOMPLETE: the time limit of N s ended the observation before the program ended (still running: challenge.exe (PID 100), …). Behaviour after that was not observed, so the verdict covers the observed period only and cannot be "no threat detected"."
  - in the process tree: "STILL RUNNING at the end" for each such process
  - in `report.json`: `"end_reason": "timeout"` and `run.running_at_end` (PID, name, the event ID of its start)
- The verdict is then "inconclusive" unless a rule matched: what was found still counts. The same holds when the user stops the scan (`stopped`), the limit for the whole run passes (`run_limit`), the VM switches off (`vm_stopped`) or this PC sleeps or crashes (`host_error`).
- If the program ended in time, the report says "COMPLETE" and gives the duration and the exit code.

**Criterion:** an event observed in the VM is not necessarily attributable to the sample. The tool enforces it by construction: the verdict reads only events whose process is in the sample's tree.
