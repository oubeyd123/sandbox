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
if (-not (Get-Service VBoxGuest -ErrorAction SilentlyContinue)) {
    # Not the computer model: hide-vm.ps1 gives the VM a Dell's. Guest Additions stay installed.
    throw 'This is not the lab VM (no VirtualBox Guest Additions). Run this script only inside the lab VM.'
}
if (-not $computer.UserName) { throw 'Nobody is logged in on the VM screen.' }
if (-not (Test-Path $Pythonw)) { throw 'Python is missing. Run setup.ps1 first.' }

Write-Host '[1/3] Copy the agent'
foreach ($name in $Task, $OldTask) { Stop-ScheduledTask $name -ErrorAction SilentlyContinue }
Unregister-ScheduledTask $OldTask -Confirm:$false -ErrorAction SilentlyContinue
Get-Process UpdateHelper, pythonw -ErrorAction SilentlyContinue | Stop-Process -Force  # only the agent uses them
Start-Sleep 1
Copy-Item $Pythonw $Python -Force
if (Test-Path $OldTarget) { Remove-Item $OldTarget -Recurse -Force }
New-Item -ItemType Directory -Force $Target | Out-Null
Copy-Item "$PSScriptRoot\agent\*" $Target -Force
Get-ChildItem $Target -File | ForEach-Object { $_.IsReadOnly = $false }  # files from a CD are read-only
# Only SYSTEM and administrators may open the agent's files: config.json holds the agent token, and
# a sample that runs as a normal user must not read it or change the agent.
icacls $Target /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /Q | Out-Null
if ($LASTEXITCODE) { throw 'Could not lock the agent folder' }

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
if (Test-Path $log) { Get-Content $log -Tail 5 }
throw 'The host did not accept a hello within 60 s. Is main.py (or analyze.py) running on the PC?'
