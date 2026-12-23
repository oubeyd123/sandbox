#Requires -RunAsAdministrator
# Last step in the lab VM before taking the clean snapshot ReadyForAnalysis.
# Run it after setup.ps1 and install-agent.ps1. Safe to run again.
#
#   powershell -ExecutionPolicy Bypass -File D:\prepare-snapshot.ps1
#
# Then shut Windows down and take the snapshot on the PC (see docs\vm-configuration.md).

$ErrorActionPreference = 'Stop'
$TestFolder = 'C:\TestData'
$AuditRights = 'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'

if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'VirtualBox') {
    throw 'This is not a VirtualBox VM. Run this script only inside the lab VM.'
}

Write-Host "[1/6] Test folder $TestFolder with fixed fake data"
# The same names and contents every time, so the folder's listing hash is the same in every analysis.
New-Item -ItemType Directory -Force $TestFolder | Out-Null
$files = [ordered]@{}
foreach ($m in 1..6) {
    $rows = @('Numero;Client;Montant')
    foreach ($i in 1..5) { $rows += "F2026-$m-$i;Client $i;$($m * 100 + $i * 7),00" }
    $files["Factures\Facture_2026_$('{0:D2}' -f $m).csv"] = $rows -join "`r`n"
}
foreach ($n in 1..6) {
    $files["Documents\Notes_reunion_$n.txt"] = "Reunion $n`r`nOrdre du jour: point $n, budget, planning.`r`n(donnees fictives)"
}
$files['Documents\Contacts.csv'] = "Nom;Email`r`nAlice Martin;alice@example.com`r`nBob Durand;bob@example.com"
$files['Documents\Mots_de_passe_FAUX.txt'] = "Fichier leurre: aucun vrai mot de passe.`r`nsite=example.com user=test pass=000000"
foreach ($p in 1..4) { $files["Photos\photo_$p.jpg"] = "FAKEJPEG-$p-" + ('x' * (200 * $p)) }
$files['Lisezmoi.txt'] = 'Donnees de test du bac a sable. Tout ici est fictif.'
foreach ($entry in $files.GetEnumerator()) {
    $path = Join-Path $TestFolder $entry.Key
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    [IO.File]::WriteAllText($path, $entry.Value)
}
$extra = Get-ChildItem $TestFolder -Recurse -File | Where-Object { -not $files.Contains($_.FullName.Substring($TestFolder.Length + 1)) }
if ($extra) { Write-Warning "Other files are in $TestFolder too: $($extra.FullName -join ', ')" }

Write-Host '[2/6] File auditing for the test folder'
# GUID = the "File System" audit subcategory (its name changes with the Windows language).
auditpol /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE) { throw 'auditpol failed' }
$acl = Get-Acl -LiteralPath $TestFolder -Audit
$acl.SetAuditRule((New-Object Security.AccessControl.FileSystemAuditRule('Everyone', $AuditRights,
    'ContainerInherit,ObjectInherit', 'None', 'Success')))
Set-Acl -LiteralPath $TestFolder -AclObject $acl
wevtutil sl Security /ms:268435456  # 256 MB
if ($LASTEXITCODE) { throw 'Could not resize the Security log' }

Write-Host '[3/6] Microsoft Defender and Windows Update off, UAC always asks'
# A sample that Defender deletes cannot be observed, and updates change the VM between runs.
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true `
        -DisableIOAVProtection $true -SubmitSamplesConsent NeverSend -MAPSReporting Disabled
} catch { Write-Warning "Defender settings: $($_.Exception.Message)" }
if (-not (Get-MpPreference).DisableRealtimeMonitoring) {
    throw 'Defender real-time protection is still on. Turn off Tamper Protection in Windows Security > Virus & threat protection settings, then run this again.'
}
# The policy keeps real-time protection off after a restart too; Windows can turn the setting back on.
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
New-Item $policy -Force | Out-Null
Set-ItemProperty $policy DisableRealtimeMonitoring 1 -Type DWord
# Also the services and tasks that work in the background after every start: each analysis starts
# from the same snapshot, so they would do the same work again every time.
foreach ($name in 'wuauserv', 'UsoSvc', 'SysMain', 'WSearch') {
    if (Get-Service $name -ErrorAction SilentlyContinue) {
        Set-Service $name -StartupType Disabled
        Stop-Service $name -Force -ErrorAction SilentlyContinue
    }
}
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' MaintenanceDisabled 1 -Type DWord
# A sample run as a normal user must not get administrator rights back by asking Windows quietly:
# with "Always notify" every elevation shows a prompt, and nobody answers it during a scan.
$uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty $uac ConsentPromptBehaviorAdmin 2 -Type DWord
Set-ItemProperty $uac PromptOnSecureDesktop 1 -Type DWord
Disable-ScheduledTask -TaskPath '\Microsoft\Windows\Servicing\' -TaskName 'StartComponentCleanup' -ErrorAction SilentlyContinue | Out-Null

Write-Host '[4/6] Check the agent and Sysmon'
if (-not (Get-ScheduledTask SandboxAgent -ErrorAction SilentlyContinue)) { throw 'The agent is not installed: run install-agent.ps1' }
if (-not (Test-Path 'C:\sandbox\agent\collector.py')) { throw 'The agent is too old: run install-agent.ps1 from the new CD' }
if ((Get-Service Sysmon64).Status -ne 'Running') { throw 'Sysmon is not running' }
$ErrorActionPreference = 'Continue'  # Sysmon writes its banner to the error stream
& "$env:windir\Sysmon64.exe" -accepteula -c "$PSScriptRoot\sysmon-config.xml" 2>&1 | Out-Null
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code) { throw "Sysmon refused its new settings (exit code $code)" }

Write-Host '[5/6] Wait until Windows has finished its update work (can take 30 minutes or more)'
# Work left unfinished here would start again in every analysis and slow it down.
$quiet = 0
$since = Get-Date
while ($quiet -lt 6) {  # 6 checks of 10 seconds without any
    if (Get-Process TiWorker -ErrorAction SilentlyContinue) { $quiet = 0 } else { $quiet++ }
    $minutes = [int]((Get-Date) - $since).TotalMinutes
    if ($minutes -ge 120) { throw 'Windows is still installing updates after 2 hours. Restart the VM and run this again.' }
    Write-Progress 'Waiting for Windows to finish its update work' "$minutes min, quiet for $($quiet * 10) of 60 s"
    Start-Sleep 10
}
Write-Progress 'Waiting for Windows to finish its update work' -Completed
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
    throw 'Windows needs a restart to finish its updates. Restart the VM, then run this again.'
}

Write-Host '[6/6] Remove leftovers'
Remove-Item 'C:\sandbox\setup.ps1', 'C:\sandbox\sysmon-config.xml' -ErrorAction SilentlyContinue
Remove-Item 'C:\Users\Public\Samples' -Recurse -ErrorAction SilentlyContinue

Write-Host 'PASSED. Now shut Windows down (Start > Power > Shut down) and take the snapshot on the PC.' -ForegroundColor Green
