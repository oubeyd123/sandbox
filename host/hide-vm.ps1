# Gives the VM the hardware names of a real PC, so a sample that looks for "VirtualBox" in the BIOS,
# the disk, the CD drive or the network card does not find it. No administrator needed.
#
# Run it with the VM shut down, BEFORE starting the VM for update-vm.ps1: Windows then meets the
# new hardware once, and the clean snapshot taken afterwards already knows it.
#
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\host\hide-vm.ps1
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\host\hide-vm.ps1 -Undo
#
# Not hidden (see docs\blueprint-fake-network-and-vm-hiding.md): Guest Additions (kept on purpose),
# the CPU's "hypervisor present" flag, timing, and the ACPI tables.
param([switch]$Undo)
$ErrorActionPreference = 'Stop'
$VBox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$VM = 'windows 10'
$SavedMac = Join-Path $PSScriptRoot 'data\vm-original-mac.txt'

function Invoke-VBox { & $VBox @args; if ($LASTEXITCODE) { throw "VBoxManage $($args -join ' ') failed" } }

$info = & $VBox showvminfo $VM --machinereadable
if ($info -notcontains 'VMState="poweroff"') {
    throw 'The VM is not shut down. Shut Windows down from inside the VM, then run this again.'
}
$mac = ($info | Select-String '^macaddress1="(\w+)"').Matches[0].Groups[1].Value

$bios = 'VBoxInternal/Devices/pcbios/0/Config'
$disk = 'VBoxInternal/Devices/ahci/0/Config/Port0'
$cd = 'VBoxInternal/Devices/ahci/0/Config/Port1'
$tag = -join ((48..57) + (65..90) | Get-Random -Count 7 | ForEach-Object { [char]$_ })  # like a service tag
$names = [ordered]@{
    "$bios/DmiBIOSVendor" = 'Dell Inc.'; "$bios/DmiBIOSVersion" = '1.21.0'; "$bios/DmiBIOSReleaseDate" = '08/23/2023'
    "$bios/DmiSystemVendor" = 'Dell Inc.'; "$bios/DmiSystemProduct" = 'OptiPlex 7070'; "$bios/DmiSystemVersion" = '1.0'
    "$bios/DmiSystemFamily" = 'OptiPlex'; "$bios/DmiSystemSKU" = '085A'; "$bios/DmiSystemSerial" = $tag
    "$bios/DmiBoardVendor" = 'Dell Inc.'; "$bios/DmiBoardProduct" = '0YNVJG'; "$bios/DmiBoardSerial" = "/$tag/CN7016"
    "$bios/DmiChassisVendor" = 'Dell Inc.'; "$bios/DmiChassisSerial" = $tag
    "$disk/ModelNumber" = 'Samsung SSD 860 EVO 500GB'; "$disk/FirmwareRevision" = 'RVT04B6Q'
    "$disk/SerialNumber" = "S3Z2NB0K$(Get-Random -Minimum 100000 -Maximum 999999)X"
    "$cd/ATAPIVendorId" = 'HL-DT-ST'; "$cd/ATAPIProductId" = 'DVD+-RW GU90N'; "$cd/ATAPIRevision" = 'A1C2'
}

if ($Undo) {
    foreach ($key in $names.Keys) { Invoke-VBox setextradata $VM $key }  # no value: removed
    if (Test-Path $SavedMac) { Invoke-VBox modifyvm $VM --macaddress1 (Get-Content $SavedMac).Trim() }
    Write-Host 'Undone: the VM shows VirtualBox hardware names again. Retake the snapshot (update-vm, finish-snapshot).' -ForegroundColor Yellow
    exit
}

Write-Host '[1/2] BIOS, disk and CD drive names of a Dell OptiPlex 7070'
foreach ($key in $names.Keys) {
    # "string:" keeps a value like 1.0 from being read as a number.
    Invoke-VBox setextradata $VM $key "string:$($names[$key])"
}

Write-Host '[2/2] A network card address from Intel instead of VirtualBox (08:00:27)'
if ($mac -like '080027*') {
    New-Item -ItemType Directory -Force (Split-Path $SavedMac) | Out-Null
    Set-Content $SavedMac $mac
    $new = '001B21' + (-join (1..3 | ForEach-Object { '{0:X2}' -f (Get-Random -Maximum 256) }))
    Invoke-VBox modifyvm $VM --macaddress1 $new
    Write-Host "  $mac -> $new"
} else {
    Write-Host "  already changed ($mac)"
}
Write-Host 'PASSED. Now start the VM and run D:\update-vm.ps1 in it, then finish-snapshot.ps1 here.' -ForegroundColor Green
