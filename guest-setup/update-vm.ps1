#Requires -RunAsAdministrator
# One command to update the lab VM: installs the agent, prepares the clean state, then shuts
# Windows down so the snapshot can be taken. Start main.py on the PC first.
#
#   powershell -ExecutionPolicy Bypass -File D:\update-vm.ps1

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot\install-agent.ps1"
& "$PSScriptRoot\prepare-snapshot.ps1"
Write-Host 'Shutting Windows down in 10 seconds. Then take the snapshot on the PC.' -ForegroundColor Green
shutdown /s /t 10
