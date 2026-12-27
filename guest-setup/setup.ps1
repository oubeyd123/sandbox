#Requires -RunAsAdministrator
# Installs Python and Sysmon in the lab VM, then checks that Sysmon logs a process.
# From the KVM setup CD (it holds hashes.json) everything comes from the disc. Otherwise it needs
# internet. Safe to run again.
#
#   powershell -ExecutionPolicy Bypass -File D:\setup.ps1

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # the progress bar makes downloads very slow
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$PythonUrl = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe'
$PythonSha256 = '67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb'
$SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip'
$Python = 'C:\Program Files\Python312\python.exe'  # sysmon-config.xml uses this folder too
$Downloads = Join-Path $env:TEMP 'sandbox-setup'
$HashFile = Join-Path $PSScriptRoot 'hashes.json'
$Offline = Test-Path $HashFile

function Assert-ExitCode($What, $Code) {
    if ($Code -notin 0, 3010) { throw "$What failed with exit code $Code" }  # 3010: restart needed
}

function Test-Python {
    if (-not (Test-Path $Python)) { return $false }
    & $Python -c 'import pip, ssl, ctypes' | Out-Null
    return $LASTEXITCODE -eq 0
}

$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }
New-Item -ItemType Directory -Force $Downloads | Out-Null

Write-Host '[1/4] Files'
$sysmonHash = ''
if ($Offline) {
    $files = (Get-Content $HashFile -Raw | ConvertFrom-Json).files
    foreach ($entry in $files.PSObject.Properties) {
        $path = Join-Path $PSScriptRoot $entry.Name
        if (-not (Test-Path $path)) { throw "The setup CD is not complete: $($entry.Name) is missing. Build it again." }
        if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $entry.Value) {
            throw "$($entry.Name) on the setup CD does not match its SHA-256. Build the CD again."
        }
    }
    $sysmonHash = $files.'Sysmon64.exe'
    if (-not $sysmonHash) { throw 'hashes.json has no entry for Sysmon64.exe. Build the CD again.' }
    Write-Host "All $(@($files.PSObject.Properties).Count) files on the CD match their SHA-256."
}

Write-Host '[2/4] Python (some minutes)'
if (Test-Python) {
    Write-Host 'Python is already installed.'
} else {
    $installer = Join-Path $Downloads 'python.exe'
    if ($Offline) {
        Copy-Item (Join-Path $PSScriptRoot 'python-3.12.10-amd64.exe') $installer -Force
        Set-ItemProperty $installer IsReadOnly $false
    } else {
        Invoke-WebRequest $PythonUrl -OutFile $installer -UseBasicParsing
    }
    if ((Get-FileHash $installer -Algorithm SHA256).Hash -ne $PythonSha256) {
        throw 'The Python installer does not match its expected SHA-256.'
    }
    if (Test-Path $Python) {  # left half installed by an earlier try
        Write-Host 'Removing a damaged Python first'
        Start-Process $installer '/uninstall /quiet' -Wait
    }
    $log = Join-Path $Downloads 'python.log'
    $process = Start-Process $installer "/quiet /log `"$log`" InstallAllUsers=1 PrependPath=1 Include_test=0 Include_doc=0" -Wait -PassThru
    Assert-ExitCode "Python installer (details: $log)" $process.ExitCode
    if (-not (Test-Python)) { throw "Python was installed but does not work. Details: $log" }
}

Write-Host '[3/4] Python packages'
if ($Offline) {
    & $Python -m pip install --disable-pip-version-check --no-index --find-links (Join-Path $PSScriptRoot 'wheels') psutil pywin32 requests
} else {
    & $Python -m pip install --disable-pip-version-check psutil pywin32 requests
}
Assert-ExitCode 'pip' $LASTEXITCODE
& $Python -c 'import psutil, requests, win32api, win32evtlog, win32file, win32security'
Assert-ExitCode 'Package import' $LASTEXITCODE

Write-Host '[4/4] Sysmon'
if ($Offline) {
    $sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
} else {
    $zip = Join-Path $Downloads 'Sysmon.zip'
    $folder = Join-Path $Downloads 'Sysmon'
    Invoke-WebRequest $SysmonUrl -OutFile $zip -UseBasicParsing
    Expand-Archive $zip $folder -Force
    $sysmon = Join-Path $folder 'Sysmon64.exe'
}
& (Join-Path $PSScriptRoot 'sysmon.ps1') -Exe $sysmon -Sha256 $sysmonHash

Remove-Item $Downloads -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'PASSED: Python and Sysmon are installed, and Sysmon is logging.' -ForegroundColor Green
