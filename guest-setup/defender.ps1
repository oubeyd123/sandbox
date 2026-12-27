#Requires -RunAsAdministrator
# Turns Microsoft Defender's real-time protection off in the lab VM. Never stops the setup: if
# Defender is missing or refuses, it says so. Safe to run again.
# A sample that Defender deletes cannot be observed.

$ErrorActionPreference = 'Stop'
$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }

if (-not (Get-Service WinDefend -ErrorAction SilentlyContinue)) {
    Write-Host 'Defender is not installed: nothing to turn off.'
    return
}
if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
    try {
        Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true `
            -DisableIOAVProtection $true -SubmitSamplesConsent NeverSend -MAPSReporting Disabled
    } catch { Write-Warning "Defender settings: $($_.Exception.Message)" }
    # In case it stays on: at least leave the sample and the test folder alone.
    try { Add-MpPreference -ExclusionPath 'C:\Users\Public\Downloads', 'C:\TestData' }
    catch { Write-Warning "Defender exclusions: $($_.Exception.Message)" }
}
# The policy keeps real-time protection off after a restart too; Windows can turn the setting back on.
try {
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
    if (-not (Test-Path $policy)) { New-Item $policy -Force | Out-Null }
    Set-ItemProperty $policy DisableRealtimeMonitoring 1 -Type DWord
} catch { Write-Warning "Defender policy: $($_.Exception.Message)" }

$on = $null
try { $on = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled } catch { }
if ($on) {
    Write-Warning 'DEFENDER IS STILL ON, probably because of Tamper Protection. The setup goes on, but Defender may delete samples. To fix it: Windows Security > Virus and threat protection > Manage settings > Tamper Protection off, then run the setup again.'
} elseif ($null -eq $on) {
    Write-Host 'Defender does not answer, so its real-time protection is not running or cannot be read.'
} else {
    Write-Host 'Defender real-time protection is off.'
}
