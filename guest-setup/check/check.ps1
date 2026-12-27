# Checks if this Windows can be watched the way Fennec needs. Runs in the throw-away VM made by
# host/kvm/check-win10.sh, never on a real PC: it installs Sysmon and changes the audit settings.
# Every result is shown here and sent to the host as numbered JSON lines over COM1.

$ErrorActionPreference = 'Stop'
$folder = 'C:\sbx-check'
$script:number = 0
$script:port = $null

function Send($name, $data) {
    $line = [ordered]@{ n = $script:number; check = $name; data = $data } | ConvertTo-Json -Compress -Depth 4
    $script:number++
    if ($script:port) { $script:port.Write($line + "`n") }
    if ($name -ne 'fill') { Write-Host $line }
}

# Runs one check. An error is a result too, and does not stop the checks after it.
function Check($name, [scriptblock]$body) {
    try { Send $name (& $body) }
    catch { Send $name ([ordered]@{ error = "$($_.Exception.Message)" }) }
}

if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -notmatch 'QEMU') {
    Write-Host 'This is not the test VM, so nothing was done.' -ForegroundColor Red
    exit 1
}

# ---- COM1 --------------------------------------------------------------------------------------
$ports = @([System.IO.Ports.SerialPort]::GetPortNames())
try {
    $script:port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
    $script:port.Encoding = New-Object System.Text.UTF8Encoding $false
    $script:port.WriteTimeout = 20000
    $script:port.Open()
} catch {
    $script:port = $null
    Write-Host "COM1 cannot be used: $($_.Exception.Message)" -ForegroundColor Red
}

Check 'windows' {
    $os = Get-CimInstance Win32_OperatingSystem
    $defender = Get-Service WinDefend -ErrorAction SilentlyContinue
    [ordered]@{
        name = $os.Caption; build = [Environment]::OSVersion.Version.ToString()
        revision = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
        powershell = $PSVersionTable.PSVersion.ToString(); ports = ($ports -join ',')
        memory_mb = [int]($os.TotalVisibleMemorySize / 1024); free_mb = [int]($os.FreePhysicalMemory / 1024)
        defender = $(if ($defender) { "$($defender.Status)" } else { 'not installed' })
        defender_command = [bool](Get-Command Get-MpPreference -ErrorAction SilentlyContinue)
    }
}

if ($script:port) {
    # 128 KB in numbered lines: the host looks for missing ones, the clock gives the speed.
    Check 'serial_speed' {
        $text = 'x' * 480
        $watch = [Diagnostics.Stopwatch]::StartNew()
        foreach ($i in 1..256) { Send 'fill' $text }
        while ($script:port.BytesToWrite -gt 0) { Start-Sleep -Milliseconds 50 }
        [ordered]@{ lines = 256; seconds = [math]::Round($watch.Elapsed.TotalSeconds, 2) }
    }
}

# ---- Sysmon ------------------------------------------------------------------------------------
$sysmonLog = 'Microsoft-Windows-Sysmon/Operational'
Check 'sysmon_install' {
    $exe = Join-Path $env:TEMP 'Sysmon64.exe'
    Copy-Item (Join-Path $PSScriptRoot 'Sysmon64.exe') $exe -Force
    $signature = Get-AuthenticodeSignature $exe
    $ErrorActionPreference = 'Continue'  # Sysmon writes its banner to the error stream
    $text = (& $exe -accepteula -i (Join-Path $PSScriptRoot 'sysmon-config.xml') 2>&1 | Out-String)
    $code = $LASTEXITCODE
    Start-Sleep -Seconds 3
    $service = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    [ordered]@{
        version = (Get-Item $exe).VersionInfo.FileVersion; signature = "$($signature.Status)"; exit_code = $code
        service = $(if ($service) { "$($service.Status)" } else { 'missing' })
        output = $text.Substring([math]::Max(0, $text.Length - 600))
    }
}

# ---- renames: who, old name, new name ------------------------------------------------------------
$began = Get-Date
$run = $null
Check 'rename' {
    if (Test-Path $folder) { Remove-Item $folder -Recurse -Force }
    New-Item -ItemType Directory $folder | Out-Null
    # The number is the "File System" audit category, whose name depends on the Windows language.
    & auditpol.exe /set '/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol ended with code $LASTEXITCODE" }
    $everyone = New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
    $acl = Get-Acl $folder -Audit
    $acl.AddAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule(
        $everyone, 'Delete,WriteData,AppendData', 'ContainerInherit,ObjectInherit', 'None', 'Success')))
    Set-Acl $folder $acl
    foreach ($i in 1..10) { Set-Content (Join-Path $folder "doc$i.txt") 'test' }

    $watcher = New-Object System.IO.FileSystemWatcher $folder
    Register-ObjectEvent $watcher Renamed -SourceIdentifier sbx-renamed | Out-Null
    $watcher.EnableRaisingEvents = $true
    $script:run = Start-Process cmd.exe "/c ren $folder\*.txt *.locked" -PassThru -Wait -WindowStyle Hidden
    Start-Sleep -Seconds 3

    $pairs = @(Get-Event -SourceIdentifier sbx-renamed -ErrorAction SilentlyContinue |
        ForEach-Object { "$($_.SourceEventArgs.OldName)>$($_.SourceEventArgs.Name)" })
    Unregister-Event sbx-renamed
    $watcher.Dispose()
    $named = @{}
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = $began } -ErrorAction SilentlyContinue |
        ForEach-Object {
            $fields = @{}
            foreach ($d in ([xml]$_.ToXml()).Event.EventData.Data) { $fields[$d.Name] = $d.'#text' }
            $mask = [Convert]::ToInt64($fields.AccessMask, 16)
            if (($mask -band 0x10000) -and $fields.ObjectName -like "$folder\*.txt" -and
                [Convert]::ToInt64($fields.ProcessId, 16) -eq $script:run.Id) { $named[$fields.ObjectName] = $true }
        }
    [ordered]@{ files = 10; old_and_new_name = $pairs.Count; with_the_right_process = $named.Count; example = "$($pairs[0])" }
}

Check 'sysmon_events' {
    $counts = [ordered]@{ '1' = 0; '5' = 0; '11' = 0 }
    $sawRun = $false
    Get-WinEvent -FilterHashtable @{ LogName = $sysmonLog; StartTime = $began } |
        ForEach-Object {
            $id = "$($_.Id)"
            if ($counts.Contains($id)) { $counts[$id]++ }
            if ($id -eq '1' -and $script:run -and $_.ToXml() -match "Name='ProcessId'>$($script:run.Id)<") { $sawRun = $true }
        }
    [ordered]@{ process_start = $counts['1']; process_end = $counts['5']; file_create = $counts['11']; saw_the_renaming_process = $sawRun }
}

Check 'done' { [ordered]@{ lines = $script:number } }
if ($script:port) {
    while ($script:port.BytesToWrite -gt 0) { Start-Sleep -Milliseconds 50 }
    $script:port.Close()
}
Write-Host 'Done. The host switches this VM off.' -ForegroundColor Green
