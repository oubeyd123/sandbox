#Requires -RunAsAdministrator
# The whole offline setup of the VM sbx-setup, started by setup.cmd from the CD SBXSETUP:
# Python, Sysmon, the agent, automatic logon, the clean state, then a full shutdown.
# Every line shown here also goes to the host over COM1. Safe to run again after an error.

$ErrorActionPreference = 'Stop'
$Steps = 7
$Target = 'C:\ProgramData\UpdateHelper'
$script:number = 0
$script:port = $null
$script:step = 'start'

# ---- messages, here and on COM1 ------------------------------------------------------------------

function Open-Port {
    foreach ($try in 1..15) {  # the agent may just have let go of it
        try {
            $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
            $port.Encoding = New-Object System.Text.UTF8Encoding $false
            $port.WriteTimeout = 10000
            $port.Open()
            $script:port = $port
            return
        } catch { $problem = $_.Exception.Message; Start-Sleep 1 }
    }
    Write-Host "WARNING: COM1 cannot be opened, so the host sees no progress: $problem" -ForegroundColor Yellow
}

function Close-Port {
    if ($script:port) {
        try {
            for ($i = 0; $i -lt 100 -and $script:port.BytesToWrite -gt 0; $i++) { Start-Sleep -Milliseconds 50 }
            $script:port.Close()
        } catch { }
        $script:port = $null
        Start-Sleep 1  # Windows frees the port a moment later
    }
}

function Send($Check, $Data) {
    if (-not $script:port) { return }
    try {
        $line = [ordered]@{ n = $script:number; check = $Check; data = $Data } | ConvertTo-Json -Compress -Depth 5
        $script:port.Write($line + "`n")
        $script:number++
    } catch {
        Write-Host "WARNING: COM1 stopped working: $($_.Exception.Message)" -ForegroundColor Yellow
        $script:port = $null
    }
}

function Say($Message, $Color = 'Gray') {
    $text = "$Message".TrimEnd()
    if (-not $text) { return }
    Write-Host $text -ForegroundColor $Color
    Send 'setup' ([ordered]@{ step = $script:step; message = $text.Substring(0, [math]::Min(3000, $text.Length)) })
}

function Step($Number, $Text) {
    $script:step = "$Number/$Steps"
    Write-Host ''
    Say "=== [$Number/$Steps] $Text ===" 'Cyan'
}

# Runs one of the other scripts and passes on what it writes: 6 is Write-Host, 3 is warnings.
function Invoke-Part([scriptblock]$Part) {
    & $Part 3>&1 6>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.WarningRecord]) {
            $script:warnings += "$($_.Message)"
            Say "WARNING: $($_.Message)" 'Yellow'
        } else { Say "  $_" }
    }
}
$script:warnings = @()

function Set-Registry($Key, $Name, $Value, $Type = 'DWord') {
    try {
        if (-not (Test-Path $Key)) { New-Item $Key -Force | Out-Null }  # never -Force on a key that exists
        New-ItemProperty $Key -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    } catch { Write-Warning "Registry value ${Name}: $($_.Exception.Message)" }
}

# ---- the parts ---------------------------------------------------------------------------------

function Set-Power {
    # Before the long work: the VM must not sleep or lock during it, nor during a scan.
    powercfg /h off
    foreach ($name in 'standby-timeout-ac', 'standby-timeout-dc', 'monitor-timeout-ac', 'monitor-timeout-dc', 'disk-timeout-ac') {
        powercfg /change $name 0
    }
    powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 3  # the host's shutdown request shuts down
    powercfg /setacvalueindex SCHEME_CURRENT SUB_NONE CONSOLELOCK 0
    powercfg /setactive SCHEME_CURRENT
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $windows = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
    Set-Registry "$windows\Personalization" NoLockScreen 1
    Set-Registry $system InactivityTimeoutSecs 0
    Set-Registry $system EnableFirstLogonAnimation 0
    Set-Registry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' EnableFirstLogonAnimation 0
    Set-Registry "$windows\OOBE" DisablePrivacyExperience 1
    Set-Registry 'HKCU:\Control Panel\Desktop' ScreenSaveActive '0' 'String'
    Set-Registry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement' ScoobeSystemSettingEnabled 0
    Write-Host 'No sleep, no screen lock, no hibernation.'
}

# 0 when the password is right, otherwise the Windows error number.
function Test-Password($User, $Domain, $Password) {
    return [SbxLogon]::Test($User, $Domain, $Password)
}

function Set-AutoLogon($Account) {
    $domain, $user = $Account -split '\\', 2
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SbxLogon {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    public static int Test(string user, string domain, string password) {
        IntPtr token;
        if (LogonUser(user, domain, password, 2, 0, out token)) { CloseHandle(token); return 0; }
        return Marshal.GetLastWin32Error();
    }
}
'@
    $password = ''
    $code = Test-Password $user $domain ''
    # 1327: the password is right, but Windows limits accounts whose password is blank.
    if ($code -in 0, 1327) {
        Say '  The account has no password.'
    } else {
        $right = $false
        foreach ($try in 1..5) {
            Say "  The account $user has a password (code $code). It is needed for automatic logon." 'Yellow'
            Say '  WAITING: type the password in the VM window and press Enter.' 'Yellow'
            $password = Read-Host "  Password of $user"
            $code = Test-Password $user $domain $password
            if ($code -eq 0) { $right = $true; break }
            Say "  That password was not accepted (code $code)." 'Yellow'
        }
        if (-not $right) { throw 'Automatic logon cannot be set up without the right password. Run setup.cmd again.' }
    }
    try { Set-LocalUser -Name $user -PasswordNeverExpires $true }
    catch { Say "  Note: the password's end date was not changed: $($_.Exception.Message)" }

    # The password is stored as plain text. That is acceptable only because this is a throw-away test account.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $values = [ordered]@{ DefaultUserName = $user; DefaultDomainName = $domain; DefaultPassword = $password; AutoAdminLogon = '1' }
    foreach ($entry in $values.GetEnumerator()) {
        New-ItemProperty $winlogon -Name $entry.Key -Value $entry.Value -PropertyType String -Force | Out-Null
    }
    Remove-ItemProperty $winlogon -Name AutoLogonCount -ErrorAction SilentlyContinue
    # A notice or Ctrl+Alt+Del before the logon would stop it.
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    foreach ($name in 'LegalNoticeCaption', 'LegalNoticeText') {
        foreach ($key in $winlogon, $system) { Remove-ItemProperty $key -Name $name -ErrorAction SilentlyContinue }
    }
    New-ItemProperty $system -Name DisableCAD -Value 1 -PropertyType DWord -Force | Out-Null
    $now = Get-ItemProperty $winlogon
    if ($now.AutoAdminLogon -ne '1' -or $now.DefaultUserName -ne $user) { throw 'Windows did not keep the automatic logon settings.' }
    Say "  Windows will log in as $user by itself."
}

function Stop-Agent {
    Stop-ScheduledTask UpdateHelper -ErrorAction SilentlyContinue
    Get-Process UpdateHelper -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 2
}

function Get-Image {
    $os = Get-CimInstance Win32_OperatingSystem
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $defender = [ordered]@{ service = 'not installed'; realtime = 'unknown' }
    $service = Get-Service WinDefend -ErrorAction SilentlyContinue
    if ($service) {
        $defender.service = "$($service.Status)"
        try { $defender.realtime = $(if ((Get-MpComputerStatus).RealTimeProtectionEnabled) { 'on' } else { 'off' }) } catch { }
    } else { $defender.realtime = 'off' }
    $name = 'SvcHelper64', 'Sysmon64' | Where-Object { Get-Service $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
    $program = "$env:windir\$name.exe"
    $python = 'C:\Program Files\Python312\python.exe'
    $tools = [ordered]@{ python = "$(& $python -c 'import platform; print(platform.python_version())')" }
    foreach ($package in 'psutil', 'pywin32', 'requests') {
        $tools[$package] = "$(& $python -c "import importlib.metadata as m; print(m.version('$package'))")"
    }
    $tools.sysmon = "$((Get-Item $program).VersionInfo.FileVersion)".Trim()
    $tools.sysmon_sha256 = (Get-FileHash $program -Algorithm SHA256).Hash.ToLower()
    $tools.sysmon_service = $name
    $dotnet = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    $tools.dotnet = $(if ($dotnet) { "$($dotnet.Version)" } else { 'missing' })
    return [ordered]@{
        windows_build = "$($version.CurrentBuild).$($version.UBR)"; edition = "$($version.EditionID)"
        name = "$($os.Caption)"; release = "$($version.DisplayVersion)"; language = "$((Get-Culture).Name)"
        account = $env:USERNAME; uac = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
        defender = $defender; tools = $tools; warnings = @($script:warnings | Select-Object -First 20)
        made_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

# ---- the setup ---------------------------------------------------------------------------------

try { $Host.UI.RawUI.WindowTitle = 'Fennec setup: do not click inside this window' } catch { }
Write-Host 'Fennec setup. It takes 10 to 30 minutes and then switches Windows off.' -ForegroundColor Green
Write-Host 'Do not click inside this window: a click pauses it (Esc goes on).' -ForegroundColor Yellow

try {
    # Before anything is changed: is this really the VM, and the right account?
    $virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
        Where-Object PSChildName -match '^VEN_(1AF4|1B36|1234)&'
    if (-not $virtual) { throw 'This is not the VM sbx-setup (no KVM hardware), so nothing was done.' }
    $account = (Get-CimInstance Win32_ComputerSystem).UserName
    $current = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not $account) { throw 'Windows does not say who is logged in on the screen. Restart the VM and try again.' }
    if ($account -ne $current) {
        throw "The setup runs as $current, but $account is logged in. $account must be an administrator: log in with an administrator account and run setup.cmd again."
    }
    # After a first run the agent starts at logon and holds COM1.
    Stop-Agent
    Open-Port

    Step 1 'Power, screen lock and automatic logon'
    Say "  Account: $account"
    Invoke-Part { Set-Power }
    Set-AutoLogon $account
    Say '  Nothing more to do for you: the rest runs by itself and ends with a shutdown.' 'Green'

    Step 2 'Microsoft Defender'
    Invoke-Part { & "$PSScriptRoot\defender.ps1" }

    Step 3 'Python and Sysmon from the CD'
    Invoke-Part { & "$PSScriptRoot\setup.ps1" }

    Step 4 'The agent'
    Say '  COM1 is given to the agent for the test, so the host sees no progress for up to 2 minutes.'
    Close-Port
    try { $parts = @(& "$PSScriptRoot\install-agent.ps1" 3>&1 6>&1 | ForEach-Object { Write-Host "  $_"; "$_" }) }
    finally {
        Stop-Agent  # it starts again by itself at the next logon
        Open-Port
    }
    Say "  $($parts[-1])" 'Green'

    Step 5 'Test folder and clean state'
    Invoke-Part { & "$PSScriptRoot\prepare-snapshot.ps1" -KeepSysmonName }

    Step 6 'Record what is installed'
    $image = Get-Image
    [IO.File]::WriteAllText("$Target\image.json", ($image | ConvertTo-Json -Depth 5))
    Send 'image' $image
    Say "  Windows $($image.windows_build) $($image.edition), Defender $($image.defender.realtime), Sysmon $($image.tools.sysmon) as $($image.tools.sysmon_service)"
    if ($image.tools.dotnet -eq 'missing') { Say 'WARNING: .NET Framework 4 is missing, so the C# test samples cannot run.' 'Yellow' }
    Remove-Item "$Target\agent.log", "$Target\launched-*", "$Target\outside.go" -ErrorAction SilentlyContinue

    Step 7 'Shut down'
    if ($script:warnings.Count) { Say "  $($script:warnings.Count) warning(s), see above." 'Yellow' }
    Say 'PASSED: the setup is complete. Windows switches off in 20 seconds.' 'Green'
    Send 'done' ([ordered]@{ ok = $true })
    Close-Port
    shutdown.exe /s /f /t 20
    if ($LASTEXITCODE) { throw 'Windows did not accept the shutdown. Use Start > Power > Shut down.' }
} catch {
    $where = "$(Split-Path "$($_.InvocationInfo.ScriptName)" -Leaf) line $($_.InvocationInfo.ScriptLineNumber)"
    $message = "FAILED in step $($script:step): $($_.Exception.Message) [$where]"
    Write-Host ''
    Say $message 'Red'
    Write-Host 'Correct the problem, then double-click setup.cmd on the CD again. It is safe to repeat.' -ForegroundColor Red
    Send 'done' ([ordered]@{ ok = $false; error = $message })
    Close-Port
}
