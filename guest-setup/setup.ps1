#Requires -RunAsAdministrator
# Installs Python and Sysmon in the lab VM, then checks that Sysmon logs a process.
# Needs internet and sysmon-config.xml in the same folder. Safe to run again.
#
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\setup.ps1

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # the progress bar makes downloads very slow
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$PythonUrl = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe'
$PythonSha256 = '67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb'
$SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip'
$Python = 'C:\Program Files\Python312\python.exe'  # sysmon-config.xml uses this folder too
$Log = 'Microsoft-Windows-Sysmon/Operational'
$Config = Join-Path $PSScriptRoot 'sysmon-config.xml'
$Downloads = Join-Path $env:TEMP 'sandbox-setup'

function Assert-ExitCode($What, $Code) {
    if ($Code -notin 0, 3010) { throw "$What failed with exit code $Code" }  # 3010: restart needed
}

# The lab VM has virtual hardware no real PC has: VirtualBox's (80EE) or QEMU/KVM's (the others).
# Not the computer model: the lab VM shows a Dell's.
$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }
if (-not (Test-Path $Config)) { throw "Missing $Config" }
[xml](Get-Content $Config -Raw) | Out-Null  # stops here if the file was pasted incompletely
New-Item -ItemType Directory -Force $Downloads | Out-Null

Write-Host '[1/4] Python'
if (-not (Test-Path $Python)) {
    $installer = Join-Path $Downloads 'python.exe'
    Invoke-WebRequest $PythonUrl -OutFile $installer -UseBasicParsing
    if ((Get-FileHash $installer -Algorithm SHA256).Hash -ne $PythonSha256) {
        throw 'The Python installer does not match its expected SHA-256.'
    }
    $process = Start-Process $installer '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0' -Wait -PassThru
    Assert-ExitCode 'Python installer' $process.ExitCode
}

Write-Host '[2/4] Python packages'
& $Python -m pip install --disable-pip-version-check psutil pywin32 requests
Assert-ExitCode 'pip' $LASTEXITCODE
& $Python -c 'import psutil, requests, win32evtlog'
Assert-ExitCode 'Package import' $LASTEXITCODE

Write-Host '[3/4] Sysmon'
$zip = Join-Path $Downloads 'Sysmon.zip'
$folder = Join-Path $Downloads 'Sysmon'
Invoke-WebRequest $SysmonUrl -OutFile $zip -UseBasicParsing
Expand-Archive $zip $folder -Force
$sysmon = Join-Path $folder 'Sysmon64.exe'
$signature = Get-AuthenticodeSignature $sysmon
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw 'Sysmon64.exe is not signed by Microsoft.'
}
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmon -accepteula -c $Config
} else {
    & $sysmon -accepteula -i $Config
}
Assert-ExitCode 'Sysmon' $LASTEXITCODE
wevtutil sl $Log /ms:268435456  # 256 MB, so a busy run does not overwrite its own events
Assert-ExitCode 'Sysmon log size' $LASTEXITCODE

Write-Host '[4/4] Check: Sysmon logs Notepad starting'
$notepad = Start-Process notepad -PassThru
$found = $null
for ($i = 0; $i -lt 10 -and -not $found; $i++) {
    Start-Sleep 1
    $found = Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = 1 } -MaxEvents 200 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match "(?m)^ProcessId: $($notepad.Id)\s*$" }
}
Stop-Process -Id $notepad.Id -ErrorAction SilentlyContinue
if (-not $found) { throw 'Sysmon did not log Notepad starting.' }

Write-Host 'PASSED: Python and Sysmon are installed, and Sysmon is logging.' -ForegroundColor Green
