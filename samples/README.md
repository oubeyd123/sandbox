# Test samples

Harmless programs that imitate incidents, to check the sandbox's verdicts. All but `00_nothing`, which
does nothing at all, refuse to run outside the lab VM (KVM or VirtualBox). They work on the fake files in
`C:\TestData`; some also add entries such as a login entry or a task for Notepad, or a small script in Temp.
Resetting the VM undoes everything.

The expected verdicts follow from the rules. Results on the real VM are recorded in [PROGRESS.md](../PROGRESS.md).

| Sample | What it does | Expected verdict | Expected detections |
|---|---|---|---|
| `00_nothing` | starts and exits at once: shows Windows' own background activity (T14) | clean | none |
| `01_ransomware_like` | renames all files to `.locked`, leaves a note | malicious | mass renaming, ransom note |
| `02_wiper_like` | deletes all files | malicious | mass deletion |
| `03_persistence` | starts Notepad at every login | malicious | Run key, scheduled task |
| `04_dropper` | writes a script into Temp and runs it | suspicious | executable dropped, shell (info) |
| `05_child_does_it` | a child process does the renames | malicious | mass renaming, by the child's PID |
| `06_mass_edit` | adds a line to every file | suspicious | mass modification |
| `07_harmless_report` | writes one summary file | clean | folder changes (info) |
| `08_harmless_commands` | runs two shell commands | clean | shell (info) |
| `09_runs_too_long` | waits 15 minutes | inconclusive, and INCOMPLETE | none; its PID listed as still running |
| `10_network` | looks up a domain, connects to the PC | clean | network attempt (info) |
| `11_wmi_escape` | starts its child through WMI (the child's parent is WmiPrvSE.exe), which renames all files | malicious | mass renaming, by a process "started through WMI" |
| `12_task_escape` | copies itself to Temp, has the Task Scheduler run the copy, which renames all files | malicious | scheduled task, mass renaming by the copy |
| `13_stops_logging` | stops Sysmon, then renames all files | malicious | tampering with the monitoring, mass renaming |
| `14_downloader` | downloads `updater_tool.exe` (the fake internet sends a harmless stand-in) and runs it | malicious | downloads a program, runs what it downloaded |
| `15_exfil` | uploads `Documents\Contacts.csv` from the test folder to a server | malicious | sends test-folder files away |
| `16_vm_check` | measures the hiding: lists which VM signs it finds and posts the list to the fake internet | clean | network attempt (info); its list is in the report's Network section |
| `21_reset_marker_write` | first half of the reset test (T1): writes `RESET_MARKER.txt` and a login entry for Notepad | suspicious | Run key, folder changes (info) |
| `22_reset_marker_check` | second half, run right after 21: creates `RESET_OK.txt` if neither is there, otherwise `RESET_FAILED.txt` | clean, with `RESET_OK.txt` added | folder changes (info) |
| `23_child_renames_30` | creates 30 files, then a **child** gives all 30 a new extension (T2) | clean | folder changes (info): 30 renames by the child, marked Descendant |
| `24_harmless_wait` | writes one file and waits 20 seconds; with `--test-outside-process` it is test T3 | clean | folder changes (info) |
| `25_harmless_installer` | unpacks 25 files into its own new folder and renames them, like an installer (T7) | clean | folder changes (info) |
| `26_stops_agent` | run as administrator: ends the sandbox's own agent, then waits (T9) | inconclusive, with the gap reported | none |

`17` to `20` chain several behaviours; see the main [README](../README.md).

## Real results on KVM, 27 December 2026

Time limit 60 s (09: 20 s), normal user rights, no network.

| Sample | Verdict | Findings (without information-only ones) |
|---|---|---|
| `00_nothing` (5 runs) | no threat detected | none |
| `01_ransomware_like` | malicious | mass renaming, ransom note |
| `02_wiper_like` | malicious | mass deletion |
| `03_persistence` | malicious | Run key, scheduled task |
| `04_dropper` | suspicious | executable dropped |
| `05_child_does_it` | malicious | mass renaming, by the child |
| `06_mass_edit` | suspicious | mass modification |
| `07_harmless_report` | no threat detected | none |
| `08_harmless_commands` | no threat detected | none |
| `09_runs_too_long` | inconclusive | none; still running at the limit |
| `10_network` | no threat detected | none |
| `11_wmi_escape` | malicious | mass renaming, by the process started through WMI |
| `12_task_escape` | malicious | mass renaming, scheduled task, executable dropped |
| `13_stops_logging` | malicious | mass renaming. It could not stop Sysmon, not even as administrator (run 49) |
| `14_downloader` | suspicious | executable dropped; time limit reached, no server answered |
| `15_exfil` | inconclusive | none; time limit reached, no server answered |
| `16_vm_check` | inconclusive | none; time limit reached, no server answered |
| `17_ransomware_full` | malicious | mass renaming, shadow copies, Defender, Run key, ransom note, executable dropped |
| `18_tree_escape` | malicious | mass renaming, masquerading, scheduled task, executable dropped |
| `19_stealer` | malicious | password theft, Wi-Fi passwords, hidden script, PC survey, executable dropped |
| `20_backdoor` | malicious | new account, security off, service, executable dropped |
| `21_reset_marker_write` | suspicious | Run key |
| `22_reset_marker_check` | no threat detected | none; created `RESET_OK.txt` |
| `23_child_renames_30` | no threat detected | none; 30 of 30 renames by the child |
| `24_harmless_wait` with an unrelated process renaming the folder | no threat detected | none; 20 of 20 renames marked Unrelated |
| `25_harmless_installer` | no threat detected | none |
| `26_stops_agent`, as administrator | inconclusive | none; "the agent in the VM stopped reporting" |

No harmless sample was called suspicious or malicious. `10`, `15` and `16` imitate online behaviour that this VM cannot show.

**Why 23 is clean.** The mass renaming rule counts only files that were in the folder before the program
started, and these 30 are its own. The sample tests attribution, not the verdict. For a child that renames
original files, use `05_child_does_it` (malicious).

**Without a network card (KVM)**, `10`, `14`, `15`, `16`, `19` and `20` cannot do their online part: nothing is
downloaded or sent, and only the attempts are listed. The table gives the results with the fake internet of the
VirtualBox VM. On KVM, `14` and `15` lose the findings that need an answer from a server; record what they
really give there.

11 to 13 try to escape the sandbox's watch. Before the fix, 11 and 12 came out clean:
their renames were made by processes the sample was not the parent of.

## Build and analyze

On Linux, with Mono's compiler. Never run the results on the host, not even with Wine.

```bash
mkdir -p samples/built
for s in samples/source/*_*.cs; do
  mcs -nologo -optimize -r:System.Management.dll -out:"samples/built/$(basename "$s" .cs).exe" "$s" samples/source/Lab.cs
done
cd host && .venv/bin/python analyze.py --vm kvm ../samples/built/01_ransomware_like.exe --timeout 60
```

On Windows: `powershell -ExecutionPolicy Bypass -File samples\build.ps1`, then in `host`:
`.\.venv\Scripts\python analyze.py ..\samples\01_ransomware_like.exe --timeout 60`
