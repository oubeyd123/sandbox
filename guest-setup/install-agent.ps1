#Requires -RunAsAdministrator
# Copies the agent into the lab VM and starts it at every logon. Run setup.ps1 first.
# Safe to run again, for example after the agent has changed.
#
#   powershell -ExecutionPolicy Bypass -File D:\install-agent.ps1

$ErrorActionPreference = 'Stop'

$Target = 'C:\sandbox\agent'
$Python = 'C:\Program Files\Python312\pythonw.exe'  # pythonw: no console window
$Task = 'SandboxAgent'

$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.Model -ne 'VirtualBox') {
    throw 'This is not a VirtualBox VM. Run this script only inside the lab VM.'
}
if (-not $computer.UserName) { throw 'Nobody is logged in on the VM screen.' }
if (-not (Test-Path $Python)) { throw 'Python is missing. Run setup.ps1 first.' }

Write-Host '[1/3] Copy the agent'
Stop-ScheduledTask $Task -ErrorAction SilentlyContinue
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
