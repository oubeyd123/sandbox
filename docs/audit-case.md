# Audit case: 30 renames attributed to the wrong process

**Situation.** A report attributes 30 renames to the launched file, but the trace shows that another process did them.
**Test trace.** The initial process is PID 100, its child is PID 110, and PID 900 is outside their tree. The 30 renames come from PID 900.

**Short answer.** The process that did the renames is PID 900, not the launched file. If PID 900 is outside the sample's tree, the 30 renames do not count against the sample: the verdict goes from **Malicious** to **No threat detected**, or to **Inconclusive** if any events are missing. If PID 900 is in the tree, or linked to it by evidence, the verdict stays Malicious and the report names PID 900 as the actor.

The trace is reproduced in `host/test_rules.py` (`SampleModeTest`), `host/test_report.py` (`RelationshipTest`) and the simulator (`simulate_vm.py --scenario audit`), so the answers below are checked by tests with made-up events.

**Also shown on the real VM (27 December 2026):**

| Run | Who renamed the files | Attributed to | Relationship | Verdict |
|---|---|---|---|---|
| [35](results/35_unrelated_process.html): a harmless sample waits while an unrelated process renames the folder | `powershell.exe`, PID 3980 | that process, for 20 of 20 renames | Unrelated | **No threat detected** |
| [7](results/07_child_renames.html): the sample's child renames the folder | the child, PID 2092, not the launched file (PID 3732) | the child, for 19 of 19 renames | Descendant | **Malicious** |
| [22](results/22_scheduled_task.html): a copy of the sample, started by the Task Scheduler, renames the folder | `lab_updater.exe`, PID 3752 | that process | Linked, citing the event that wrote its file | **Malicious** |

The same kind of renames gives three different answers, because only the relationship of the acting process differs. (The brief says 30 renames; the test folder holds 19 files, plus one that the sample of run 35 wrote. Run 15 covers 30: a child renamed 30 of 30 files that the sample had made.)

## 01 Relations between the processes, and who did the renames

How the sandbox rebuilds the tree:

1. **The root is known exactly.** The agent starts the sample itself and reports its PID (event `sample_start`). The root is the Sysmon "process created" event (event 1) for that PID, here **PID 100**.
2. **The children come from Sysmon's parent links**, using the process GUIDs (`ProcessGuid` / `ParentProcessGuid`). A GUID is unique to one process, even if Windows reuses its PID later. PID 110 has PID 100 as its parent, so it is in the tree.
3. **PID 900** has no parent link to 100 or 110: it was already running, or another process started it. No other recorded event ties it to them either. So it is **outside the tree**.

How each rename is attributed:

- The folder watcher records the rename (old name → new name) but not which process did it.
- Windows file auditing records Security event 4663 with the process ID and the DELETE access that a rename needs on the old name.
- The sandbox pairs each rename with the audit event on the same file, closest in time (at most 5 s apart). That gives **PID 900** for all 30 renames.
- An event is attributed to the sample only if its process was in the tree at that moment. So the 30 renames are labelled **"outside the tree"**, not "sample".

```
challenge.exe  PID 100  (parent 5012 = the agent)   Sample
    challenge.exe  PID 110  (parent 100)            Descendant
other.exe      PID 900  (parent 820)                Unrelated: 30 renames
```

Every important event in the report names its actual process (name, PID and start event; the GUID is in `report.json` and the process tree) and one of five relationships. The findings and the outside activity also show the chain of parents.

| Relationship | Meaning | Counts for the verdict? |
|---|---|---|
| **Sample** | The process the agent started | Yes |
| **Descendant** | Its chain of parents leads to the sample | Yes |
| **Linked** | Not a descendant, but one recorded event ties it, or a process it descends from, to the tree. The report cites that event | Yes, from that event on |
| **Unrelated** | No link was recorded, and no events are known to be missing | No |
| **Unknown** | No link was recorded, but events are missing, or the start or parent of the process was never recorded | No. Missing events also rule out "no threat detected" |

## 02 How the verdict changes

The 30 renames give the files a new extension, so they match the rule "Mass renaming" (high) if their process counts as the sample's.

| What the trace shows about PID 900 | Relationship | Verdict |
|---|---|---|
| It descends from PID 100 or 110 | Descendant | **Malicious.** The report names PID 900 as the actor, not the launched file |
| PID 100 or 110 started a thread inside it (Sysmon event 8) | Linked, from the injection on | **Malicious**, for the injection and for the renames after it. Renames before the injection do not count |
| The tree caused its start through WMI, a scheduled task, a service, a Run key or a file it wrote | Linked, citing the event | **Malicious** |
| None of these, and no events are missing | Unrelated | The renames drop out of the argument. With nothing else against the sample: **No threat detected** |
| None of these, but events are missing (lost events, Sysmon stopped, silent agent) | Unknown | **Inconclusive** if nothing else was found. The missing link proves nothing here |

Other findings against the sample's own tree keep their weight in every row.

In the test trace, PID 900 is Unrelated. The renames are evidence against PID 900, not against the sample. Observed **in** the VM does not mean caused **by** the sample. The report still lists the 30 renames under the activity that is not the sample's, with the PID, the chain of parents and event numbers: visible, but not counted. A report that blames the sample for them would be a false alert.

**Indirect launches are linked automatically.** Nobody has to check them by hand. The tool compares each new process with:

- the commands the tree issued (`schtasks /tr`, `sc binPath=`, `wmic process call create`) and the service and Run key values it wrote;
- the programs and scripts the tree wrote or downloaded;
- the parent `WmiPrvSE.exe`, while the tree is running. This is the weakest evidence: any process that WMI starts during that time is linked, because the trace does not say who asked for it.

**What this cannot see.** Sysmon reports the parent that a process declares. If the sample fakes the parent of PID 900 and none of the evidence above exists, PID 900 appears as Unrelated. Every report states this limit.

## 03 Analysis ended by the time limit before the program finished

- The clock starts when the sample starts. The observation ends either when every process of the tree has ended (Sysmon event 5 for each), or when the time limit (`--timeout`, default 120 s) is reached.
- At that moment the tool records the processes of the tree **that have no "process ended" event yet**.
- If any are left, the report says so in four places:
  - as the reason for the end of the observation: "time limit reached"
  - in the reasons: "INCOMPLETE: the time limit of N s ended the observation before the program ended (still running: challenge.exe (PID 100), …)"
  - in the process tree: "still running at the end" for each such process
  - in `report.json`: `"end_reason": "timeout"` and `run.running_at_end` (PID, name, the event ID of its start)
- The verdict is then "inconclusive" unless a rule matched: what was found still counts. The same holds when the user stops the scan (`stopped`), the limit for the whole run passes (`run_limit`), the VM switches off (`vm_stopped`) or this PC sleeps or crashes (`host_error`).
- If the program ended in time, the report says "COMPLETE" and gives the duration and the exit code.

**Criterion:** an event observed in the VM is not necessarily attributable to the sample. The tool enforces it by construction: the rules count only events whose process is in the sample's tree.
