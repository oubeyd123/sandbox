#Requires -RunAsAdministrator
# Last step in the lab VM before taking the clean snapshot ReadyForAnalysis.
# Run it after setup.ps1 and install-agent.ps1. Safe to run again.
#
#   powershell -ExecutionPolicy Bypass -File D:\prepare-snapshot.ps1
#
# Then shut Windows down and take the snapshot on the PC (see docs\vm-configuration.md).

param([switch]$KeepSysmonName)  # setup-all.ps1: sysmon.ps1 has just chosen the name
$ErrorActionPreference = 'Stop'
$TestFolder = 'C:\TestData'
$AuditRights = 'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'

# The lab VM has virtual hardware no real PC has: VirtualBox's (80EE) or QEMU/KVM's (the others).
# Not the computer model: the lab VM shows a Dell's.
$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }
$AgentConfig = 'C:\ProgramData\UpdateHelper\config.json'

# Sets one registry value and keeps the others of its key.
function Set-Registry($Key, $Name, $Value, $Type = 'DWord') {
    try {
        if (-not (Test-Path $Key)) { New-Item $Key -Force | Out-Null }
        New-ItemProperty $Key -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    } catch { Write-Warning "Registry value ${Name}: $($_.Exception.Message)" }
}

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
$everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'  # its name depends on the Windows language
$acl.SetAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($everyone, $AuditRights,
    'ContainerInherit,ObjectInherit', 'None', 'Success')))
Set-Acl -LiteralPath $TestFolder -AclObject $acl
wevtutil sl Security /ms:268435456  # 256 MB
if ($LASTEXITCODE) { throw 'Could not resize the Security log' }

Write-Host '[3/8] Microsoft Defender and Windows Update off, UAC always asks'
# Updates change the VM between runs.
& "$PSScriptRoot\defender.ps1"
# Also the services and tasks that work in the background after every start: each analysis starts
# from the same snapshot, so they would do the same work again every time.
foreach ($name in 'wuauserv', 'UsoSvc', 'SysMain', 'WSearch') {
    if (Get-Service $name -ErrorAction SilentlyContinue) {
        try {
            Set-Service $name -StartupType Disabled
            Stop-Service $name -Force -ErrorAction SilentlyContinue
        } catch { Write-Warning "Service ${name}: $($_.Exception.Message)" }
    }
}
Set-Registry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' MaintenanceDisabled 1
# A sample run as a normal user must not get administrator rights back by asking Windows quietly:
# with "Always notify" every elevation shows a prompt, and nobody answers it during a scan.
$uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-Registry $uac ConsentPromptBehaviorAdmin 2
Set-Registry $uac PromptOnSecureDesktop 1
Disable-ScheduledTask -TaskPath '\Microsoft\Windows\Servicing\' -TaskName 'StartComponentCleanup' -ErrorAction SilentlyContinue | Out-Null
powercfg /h off  # shutting down then really ends Windows, and the snapshot holds no old state
if ($LASTEXITCODE) { Write-Warning "Hibernation could not be turned off (exit code $LASTEXITCODE)" }

Write-Host '[4/8] Fake internet: trust its certificate authority, use it for DNS'
$serial = (Get-Content $AgentConfig -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json).channel -eq 'serial'
$card = Get-CimInstance Win32_NetworkAdapter -ErrorAction SilentlyContinue | Where-Object PNPDeviceID -like 'PCI\*'
if ($serial -or -not $card) {
    Write-Host 'Skipped: this VM has no network.'
} else {
    # Only for the fake internet's HTTPS answers; this authority exists only on the PC running the sandbox.
    $ca = Join-Path $PSScriptRoot 'fakenet-ca.crt'
    if (Test-Path $ca) {
        Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    } else {
        Write-Warning 'No fakenet-ca.crt on the CD: HTTPS to the fake internet will show server names only.'
    }
    & "$PSScriptRoot\network.ps1"
}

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
try {
$shell = New-Object -ComObject WScript.Shell
foreach ($file in $personal.Keys) {  # recent documents, as after a few days of use
    $link = $shell.CreateShortcut((Join-Path "$env:APPDATA\Microsoft\Windows\Recent" ((Split-Path $file -Leaf) + '.lnk')))
    $link.TargetPath = $file
    $link.Save()
}
} catch { Write-Warning "Recent documents: $($_.Exception.Message)" }
if ("$env:COMPUTERNAME $env:USERNAME" -match 'sandbox|malware|virus|analy|sample|test|lab|vbox|virtual') {
    Write-Warning "The computer or user name ($env:COMPUTERNAME, $env:USERNAME) tells a sample this is a lab. Rename them if you can."
}

Write-Host '[6/8] Check the agent; Sysmon under a neutral name'
if (-not (Get-ScheduledTask UpdateHelper -ErrorAction SilentlyContinue)) { throw 'The agent is not installed: run install-agent.ps1' }
if (-not (Test-Path 'C:\ProgramData\UpdateHelper\collector.py')) { throw 'The agent is too old: run install-agent.ps1 from the new CD' }
$service = 'SvcHelper64', 'Sysmon64' | Where-Object { "$((Get-Service $_ -ErrorAction SilentlyContinue).Status)" -eq 'Running' } |
    Select-Object -First 1
if (-not $service) { throw 'Sysmon is not running. Run setup.ps1 first.' }
if (-not $KeepSysmonName) {
    $program = "$env:TEMP\Sysmon64.exe"  # a copy: the installed file goes away when Sysmon is installed again
    Copy-Item "$env:windir\$service.exe" $program -Force
    & "$PSScriptRoot\sysmon.ps1" -Exe $program
    $service = 'SvcHelper64', 'Sysmon64' | Where-Object { "$((Get-Service $_ -ErrorAction SilentlyContinue).Status)" -eq 'Running' } |
        Select-Object -First 1
}
# The agent watches this service, so its settings must name the right one.
$settings = Get-Content $AgentConfig -Raw | ConvertFrom-Json
$settings | Add-Member -NotePropertyName sysmon_service -NotePropertyValue "$service" -Force
[IO.File]::WriteAllText($AgentConfig, ($settings | ConvertTo-Json))  # UTF-8 without a byte order mark
Write-Host "The agent watches the service $service."

Write-Host '[7/8] Wait until Windows has finished its update work (5 minutes at most)'
# Work left unfinished here would start again in every analysis and slow it down.
$quiet = 0
$until = (Get-Date).AddMinutes(5)
while ($quiet -lt 3 -and (Get-Date) -lt $until) {  # 3 checks of 10 seconds without any
    if (Get-Process TiWorker -ErrorAction SilentlyContinue) { $quiet = 0 } else { $quiet++ }
    Start-Sleep 10
}
if ($quiet -lt 3) { Write-Warning 'Windows is still doing update work after 5 minutes. The setup goes on; scans may be slower.' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
    Write-Warning 'Windows wants a restart to finish updates. Start the VM once more and shut it down before the snapshot is taken.'
}

Write-Host '[8/8] Remove leftovers'
Remove-Item 'C:\sandbox\setup.ps1', 'C:\sandbox\sysmon-config.xml', "$env:TEMP\Sysmon64.exe" -ErrorAction SilentlyContinue
if ((Test-Path 'C:\sandbox') -and -not (Get-ChildItem 'C:\sandbox' -Force)) { Remove-Item 'C:\sandbox' }
Remove-Item 'C:\Users\Public\Samples' -Recurse -ErrorAction SilentlyContinue  # used by older agents
Get-ChildItem 'C:\Users\Public\Downloads' -Filter *.exe -ErrorAction SilentlyContinue | Remove-Item

Write-Host 'PASSED: Windows is ready. It must now be shut down before the snapshot or the image is made.' -ForegroundColor Green
