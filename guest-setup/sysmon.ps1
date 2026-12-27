#Requires -RunAsAdministrator
# Installs Sysmon in the lab VM under a neutral name and checks that it logs a new process.
# Everything about installing Sysmon is here, so another collector can replace it.
# If the neutral name does not work, it is installed as Sysmon64. Safe to run again.
#
#   sysmon.ps1 -Exe D:\Sysmon64.exe [-Sha256 <hash>]

param([Parameter(Mandatory = $true)][string]$Exe, [string]$Sha256 = '')
$ErrorActionPreference = 'Stop'
$Log = 'Microsoft-Windows-Sysmon/Operational'
$Config = Join-Path $PSScriptRoot 'sysmon-config.xml'
$Neutral, $Usual = 'SvcHelper64', 'Sysmon64'  # Sysmon names its service after its program file
$Driver = 'SvcHlpDr'
$Work = Join-Path $env:TEMP 'sandbox-sysmon'

$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }

# Runs a program for at most 3 minutes. Returns its exit code; $script:output holds what it wrote.
function Invoke-Program($Path, $Arguments) {
    $file = Join-Path $Work 'output.txt'
    $process = Start-Process $Path $Arguments -PassThru -NoNewWindow -RedirectStandardOutput $file -RedirectStandardError "$file.err"
    $null = $process.Handle  # without this, Windows PowerShell forgets the exit code
    if (-not $process.WaitForExit(180000)) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        $script:output = 'it did not end within 3 minutes'
        return -1
    }
    $text = ((Get-Content $file, "$file.err" -ErrorAction SilentlyContinue) -join ' ') -replace '[^\x20-\x7e]', ''
    $script:output = $text.Substring([math]::Max(0, $text.Length - 600))
    return $process.ExitCode
}

function Test-Running($Name) {
    foreach ($i in 1..10) {
        $service = Get-Service $Name -ErrorAction SilentlyContinue
        if ($service -and "$($service.Status)" -eq 'Running') { return $true }
        Start-Sleep 1
    }
    return $false
}

function Remove-Sysmon {
    foreach ($name in $Neutral, $Usual) {
        $program = "$env:windir\$name.exe"
        if ((Get-Service $name -ErrorAction SilentlyContinue) -and (Test-Path $program)) {
            Write-Host "Removing the earlier Sysmon ($name)"
            $code = Invoke-Program $program '-accepteula -u force'
            if ($code) { Write-Warning "Removing $name ended with code ${code}: $script:output" }
            Start-Sleep 3
        }
    }
}

# Returns $true if Sysmon runs under this name afterwards.
function Install-Sysmon($Name, $Options) {
    $program = Join-Path $Work "$Name.exe"
    if ($program -ne $source) { Copy-Item $source $program -Force }
    $code = Invoke-Program $program "-accepteula $Options-i `"$Config`""
    if (Test-Running $Name) { return $true }
    Write-Warning "Sysmon does not run as $Name (exit code $code): $script:output"
    return $false
}

[xml](Get-Content $Config -Raw) | Out-Null
New-Item -ItemType Directory -Force $Work | Out-Null
$source = Join-Path $Work "$Usual.exe"
Copy-Item $Exe $source -Force
Set-ItemProperty $source IsReadOnly $false  # files from a CD are read-only

if ($Sha256 -and (Get-FileHash $source -Algorithm SHA256).Hash -ne $Sha256) {
    throw 'Sysmon64.exe does not match its expected SHA-256. Build the setup CD again.'
}
$signature = Get-AuthenticodeSignature $source
$microsoft = $signature.SignerCertificate -and $signature.SignerCertificate.Subject -match 'O=Microsoft Corporation'
if (-not $microsoft -or $signature.Status -in 'HashMismatch', 'NotSigned') {
    throw "Sysmon64.exe is not signed by Microsoft ($($signature.Status))."
}
if ($signature.Status -ne 'Valid') {
    # Without internet, a cut-down Windows may lack the root certificate needed for a full check.
    if (-not $Sha256) { throw "Sysmon64.exe's signature cannot be verified ($($signature.Status))." }
    Write-Warning "Windows cannot verify Sysmon's Microsoft signature ($($signature.Status)). Its SHA-256 is right, so the setup goes on."
}

$running = $null
if (Get-Service $Neutral -ErrorAction SilentlyContinue) {
    $code = Invoke-Program "$env:windir\$Neutral.exe" "-accepteula -c `"$Config`""
    if (-not $code -and (Test-Running $Neutral)) { $running = $Neutral }
}
if (-not $running) {
    Remove-Sysmon
    if (Install-Sysmon $Neutral "-d $Driver ") {
        $running = $Neutral
    } else {
        Write-Warning "Trying again with Sysmon's usual name. Samples can then see that Sysmon is there."
        Remove-Sysmon
        if (Install-Sysmon $Usual '') { $running = $Usual }
    }
}
if (-not $running) { throw "Sysmon does not run on this Windows. Last output: $script:output" }

wevtutil sl $Log /ms:268435456  # 256 MB, so a busy run does not overwrite its own events
if ($LASTEXITCODE) { throw "The size of Sysmon's log could not be set (exit code $LASTEXITCODE)" }

Write-Host "Sysmon runs as $running. Check: it logs a new process"
$found = $null
for ($i = 0; $i -lt 15 -and -not $found; $i++) {
    $test = Start-Process cmd.exe '/c exit' -PassThru -WindowStyle Hidden
    Start-Sleep 2
    $found = Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = 1 } -MaxEvents 200 -ErrorAction SilentlyContinue |
        Where-Object { $_.ToXml() -match "Name='ProcessId'>$($test.Id)<" }
}
if (-not $found) { throw "Sysmon runs as $running, but it does not log new processes." }
Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "PASSED: Sysmon is logging as $running."
