# Test samples

Harmless programs that imitate incidents, to check the sandbox's verdicts. They refuse to run
outside the VirtualBox VM, and only change the fake files in `C:\TestData` (03 also adds
a login entry and a task for Notepad, 04 writes a small script into Temp). Resetting the VM undoes everything.

| Sample | What it does | Expected verdict | Expected detections |
|---|---|---|---|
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

11 to 13 try to escape the sandbox's watch. Before the fix, 11 and 12 came out clean:
their renames were made by processes the sample was not the parent of.

Analyze one:

    cd C:\sandbox\host; .\.venv\Scripts\python analyze.py ..\samples\01_ransomware_like.exe --timeout 60

Rebuild after editing `source\`: `powershell -ExecutionPolicy Bypass -File C:\sandbox\samples\build.ps1`
