# Last step after update-vm.ps1 has shut the VM down: removes what the clean state does not need,
# then replaces the clean snapshot. No administrator needed.
#
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\host\finish-snapshot.ps1
#
#   - ejects the setup CD: it holds the agent's password and the setup scripts;
#   - turns the USB controllers off (one less virtual device to attack) and uses a PS/2 mouse,
#     which needs no USB;
#   - keeps the internet card, clipboard, drag and drop and audio off;
#   - deletes the old ReadyForAnalysis and takes it again.
$ErrorActionPreference = 'Stop'
$VBox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$VM = 'windows 10'
$Snapshot = 'ReadyForAnalysis'

function Invoke-VBox { & $VBox @args; if ($LASTEXITCODE) { throw "VBoxManage $($args -join ' ') failed" } }

$info = & $VBox showvminfo $VM --machinereadable
if ($info -notcontains 'VMState="poweroff"') {
    throw 'The VM is not shut down. Shut Windows down from inside the VM (or let update-vm.ps1 do it), then run this again.'
}
Write-Host '[1/3] Eject the setup CD'
$cd = $info | Select-String '^"(\w+)-(\d+)-(\d+)"=".*\.iso"$'
foreach ($drive in $cd) {
    $g = $drive.Matches[0].Groups
    $controller, $port, $device = $g[1].Value, $g[2].Value, $g[3].Value
    Invoke-VBox storageattach $VM --storagectl $controller --port $port --device $device --type dvddrive --medium emptydrive
}
Write-Host '[2/3] USB off, PS/2 mouse; internet, clipboard, drag and drop, audio off'
Invoke-VBox modifyvm $VM --mouse ps2 --keyboard ps2 --usb-ohci off --usb-ehci off --usb-xhci off `
    --nic2 none --clipboard-mode disabled --drag-and-drop disabled --audio-enabled off
Write-Host "[3/3] Replace the snapshot $Snapshot"
if ((& $VBox snapshot $VM list --machinereadable) -match "=`"$Snapshot`"$") { Invoke-VBox snapshot $VM delete $Snapshot }
Invoke-VBox snapshot $VM take $Snapshot --description 'Clean state for analyses'
Write-Host 'PASSED. The clean snapshot is ready; the scan page should show no warnings.' -ForegroundColor Green
