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

# The lab VM has virtual hardware no real PC has: VirtualBox's (80EE) or QEMU/KVM's (the others).
# Not the computer model: the lab VM shows a Dell's.
$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }
$Sysmon = 'SvcHelper64'  # Sysmon's service and program name in the clean VM; the agent's config.json says the same
$SysmonDriver = 'SvcHlpDr'

Write-Host "[1/8] Test folder $TestFolder with fixed fake data"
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

Write-Host '[2/8] File auditing for the test folder'
# GUID = the "File System" audit subcategory (its name changes with the Windows language).
auditpol /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE) { throw 'auditpol failed' }
$acl = Get-Acl -LiteralPath $TestFolder -Audit
$acl.SetAuditRule((New-Object Security.AccessControl.FileSystemAuditRule('Everyone', $AuditRights,
    'ContainerInherit,ObjectInherit', 'None', 'Success')))
Set-Acl -LiteralPath $TestFolder -AclObject $acl
wevtutil sl Security /ms:268435456  # 256 MB
if ($LASTEXITCODE) { throw 'Could not resize the Security log' }

Write-Host '[3/8] Microsoft Defender and Windows Update off, UAC always asks'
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

Write-Host '[4/8] Fake internet: trust its certificate authority, use it for DNS'
# Only for the fake internet's HTTPS answers; this authority exists only on the PC running the sandbox.
$ca = Join-Path $PSScriptRoot 'fakenet-ca.crt'
if (Test-Path $ca) {
    Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
} else {
    Write-Warning 'No fakenet-ca.crt on the CD: HTTPS to the fake internet will show server names only.'
}

& "$PSScriptRoot\network.ps1"

Write-Host '[5/8] Make Windows look like a PC someone uses'
# A VM with empty folders and a short history tells a sample it is a lab.
$docs, $desk, $pics = [Environment]::GetFolderPath('MyDocuments'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyPictures')
$downloads = Join-Path $env:USERPROFILE 'Downloads'
$personal = [ordered]@{
    "$docs\Budget 2026.csv" = "Mois;Loyer;Courses;Transport`r`nJanvier;650;310;75`r`nFevrier;650;295;75`r`nMars;650;330;80"
    "$docs\Liste de courses.txt" = "pain`r`nlait`r`noeufs`r`ncafe"
    "$docs\Recettes\Gratin.txt" = "Pommes de terre, creme, fromage. 45 min a 180 degres."
    "$docs\Travail\Rapport trimestre.txt" = "Rapport du trimestre: ventes en hausse, voir tableau joint."
    "$desk\A faire.txt" = "- appeler le garage`r`n- payer la facture internet`r`n- anniversaire samedi"
    "$downloads\facture_internet_0423.txt" = "Facture 0423 - montant 29,99 EUR"
}
foreach ($entry in $personal.GetEnumerator()) {
    New-Item -ItemType Directory -Force (Split-Path $entry.Key) | Out-Null
    if (-not (Test-Path $entry.Key)) { [IO.File]::WriteAllText($entry.Key, $entry.Value) }
}
$number = 2041
foreach ($picture in Get-ChildItem "$env:windir\Web\Wallpaper" -Recurse -Filter *.jpg -ErrorAction SilentlyContinue | Select-Object -First 6) {
    Copy-Item $picture.FullName (Join-Path $pics "IMG_$number.jpg") -Force
    $number += 7
}
$shell = New-Object -ComObject WScript.Shell
foreach ($file in $personal.Keys) {  # recent documents, as after a few days of use
    $link = $shell.CreateShortcut((Join-Path "$env:APPDATA\Microsoft\Windows\Recent" ((Split-Path $file -Leaf) + '.lnk')))
    $link.TargetPath = $file
    $link.Save()
}
if ("$env:COMPUTERNAME $env:USERNAME" -match 'sandbox|malware|virus|analy|sample|test|lab|vbox|virtual') {
    Write-Warning "The computer or user name ($env:COMPUTERNAME, $env:USERNAME) tells a sample this is a lab. Rename them if you can."
}

Write-Host '[6/8] Check the agent; Sysmon under a neutral name'
if (-not (Get-ScheduledTask UpdateHelper -ErrorAction SilentlyContinue)) { throw 'The agent is not installed: run install-agent.ps1' }
if (-not (Test-Path 'C:\ProgramData\UpdateHelper\collector.py')) { throw 'The agent is too old: run install-agent.ps1 from the new CD' }
$ErrorActionPreference = 'Continue'  # Sysmon writes its banner to the error stream
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    # Sysmon names its service after its program file, so a renamed copy installs as $Sysmon.
    # Its event log keeps its usual name: the agent reads it there.
    Copy-Item "$env:windir\Sysmon64.exe" "$env:TEMP\Sysmon64.exe" -Force
    Copy-Item "$env:windir\Sysmon64.exe" "$env:TEMP\$Sysmon.exe" -Force
    & "$env:windir\Sysmon64.exe" -u force 2>&1 | Out-Null
    & "$env:TEMP\$Sysmon.exe" -accepteula -d $SysmonDriver -i "$PSScriptRoot\sysmon-config.xml" 2>&1 | Out-Null
    if ((Get-Service $Sysmon -ErrorAction SilentlyContinue).Status -ne 'Running') {
        & "$env:TEMP\Sysmon64.exe" -accepteula -i "$PSScriptRoot\sysmon-config.xml" 2>&1 | Out-Null
        $ErrorActionPreference = 'Stop'
        throw "Sysmon could not be installed as $Sysmon, so it was put back as Sysmon64. Tell Claude; scans would report Sysmon as stopped."
    }
    wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456 | Out-Null
}
if ((Get-Service $Sysmon -ErrorAction SilentlyContinue).Status -ne 'Running') { $ErrorActionPreference = 'Stop'; throw 'Sysmon is not running' }
& "$env:windir\$Sysmon.exe" -accepteula -c "$PSScriptRoot\sysmon-config.xml" 2>&1 | Out-Null
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code) { throw "Sysmon refused its new settings (exit code $code)" }

Write-Host '[7/8] Wait until Windows has finished its update work (can take 30 minutes or more)'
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

Write-Host '[8/8] Remove leftovers'
Remove-Item 'C:\sandbox\setup.ps1', 'C:\sandbox\sysmon-config.xml', "$env:TEMP\Sysmon64.exe", "$env:TEMP\$Sysmon.exe" -ErrorAction SilentlyContinue
if ((Test-Path 'C:\sandbox') -and -not (Get-ChildItem 'C:\sandbox' -Force)) { Remove-Item 'C:\sandbox' }
Remove-Item 'C:\Users\Public\Samples' -Recurse -ErrorAction SilentlyContinue  # used by older agents
Get-ChildItem 'C:\Users\Public\Downloads' -Filter *.exe -ErrorAction SilentlyContinue | Remove-Item

Write-Host 'PASSED. Now shut Windows down (Start > Power > Shut down) and take the snapshot on the PC.' -ForegroundColor Green
