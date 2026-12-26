#Requires -RunAsAdministrator
# Copies the agent into the lab VM and starts it at every logon. Run setup.ps1 first.
# Safe to run again, for example after the agent has changed.
#
#   powershell -ExecutionPolicy Bypass -File D:\install-agent.ps1

$ErrorActionPreference = 'Stop'

# Neutral names, so a sample looking for a sandbox agent or for Python finds neither.
$Target = 'C:\ProgramData\UpdateHelper'
$Pythonw = 'C:\Program Files\Python312\pythonw.exe'  # pythonw: no console window
$Python = 'C:\Program Files\Python312\UpdateHelper.exe'  # the same program under another name
$Task = 'UpdateHelper'
$OldTask, $OldTarget = 'SandboxAgent', 'C:\sandbox\agent'

$computer = Get-CimInstance Win32_ComputerSystem
# The lab VM has virtual hardware no real PC has: VirtualBox's (80EE) or QEMU/KVM's (the others).
# Not the computer model: the lab VM shows a Dell's.
$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }
if (-not $computer.UserName) { throw 'Nobody is logged in on the VM screen.' }
if (-not (Test-Path $Pythonw)) { throw 'Python is missing. Run setup.ps1 first.' }

Write-Host '[1/3] Copy the agent'
foreach ($name in $Task, $OldTask) { Stop-ScheduledTask $name -ErrorAction SilentlyContinue }
Unregister-ScheduledTask $OldTask -Confirm:$false -ErrorAction SilentlyContinue
Get-Process UpdateHelper, pythonw -ErrorAction SilentlyContinue | Stop-Process -Force  # only the agent uses them
Start-Sleep 1
Copy-Item $Pythonw $Python -Force
if (Test-Path $OldTarget) { Remove-Item $OldTarget -Recurse -Force }
if (Test-Path $Target) {
    icacls $Target /reset /T /C /Q | Out-Null  # an earlier version left files nobody could open
    Remove-Item $Target -Recurse -Force
}
New-Item -ItemType Directory $Target | Out-Null
# Only SYSTEM and administrators may open the agent's files: config.json holds the agent token, and
# a sample that runs as a normal user must not read it or change the agent. Locked before the files
# arrive: they inherit it. (Not /T afterwards: on files, (OI)(CI) rights leave an empty list.)
icacls $Target /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE) { throw 'Could not lock the agent folder' }
Copy-Item "$PSScriptRoot\agent\*" $Target -Force
Get-ChildItem $Target -File | ForEach-Object { $_.IsReadOnly = $false }  # files from a CD are read-only
Get-Content (Join-Path $Target 'agent.py') -TotalCount 1 | Out-Null  # stops here if the files cannot be read

Write-Host '[2/3] Start it at logon'
$user = $computer.UserName
Register-ScheduledTask $Task -Force `
    -Action (New-ScheduledTaskAction -Execute $Python -Argument "$Target\agent.py" -WorkingDirectory $Target) `
    -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) `
    -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest) `
    -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero)) | Out-Null

Write-Host '[3/3] Check: the agent reaches the host'
$log = Join-Path $Target 'agent.log'
Remove-Item $log -ErrorAction SilentlyContinue
Start-ScheduledTask $Task
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep 1
    if ((Test-Path $log) -and (Select-String $log -Pattern 'Host accepted the hello' -Quiet)) {
        Write-Host 'PASSED: the agent is installed and the host accepted its hello.' -ForegroundColor Green
        exit
    }
}
if (-not (Test-Path $log)) {
    $code = '0x{0:X}' -f (Get-ScheduledTaskInfo $Task).LastTaskResult
    throw "The agent did not start: it wrote no log (task result $code). This is not a network problem."
}
Get-Content $log -Tail 5
throw 'The host did not accept a hello within 60 s. Is main.py (or analyze.py) running on the PC?'
