#Requires -RunAsAdministrator
# Points the lab VM's DNS and gateway at the PC, where the fake internet answers during scans.
# Needed when the VM has a fixed address: it then ignores what VirtualBox's or libvirt's DHCP
# server says. Safe to run again. prepare-snapshot.ps1 runs it too.
#
#   powershell -ExecutionPolicy Bypass -File D:\network.ps1

$ErrorActionPreference = 'Stop'
$Pc = '192.168.56.1'

# The lab VM has virtual hardware no real PC has: VirtualBox's (80EE) or QEMU/KVM's (the others).
$virtual = Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Enum\PCI -ErrorAction SilentlyContinue |
    Where-Object PSChildName -match '^VEN_(80EE|1AF4|1B36|1234)&'
if (-not $virtual) { throw 'This is not the lab VM (no VirtualBox or KVM hardware). Run this script only inside the lab VM.' }

$address = Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '192.168.56.*' | Select-Object -First 1
if (-not $address) { throw 'No network card has an address 192.168.56.x. Is the host-only network card on?' }
$index = $address.InterfaceIndex
$fixed = $address.PrefixOrigin -eq 'Manual'
Write-Host "Network card: $($address.InterfaceAlias), $($address.IPAddress) ($(if ($fixed) { 'fixed address' } else { 'address from DHCP' }))"
if ($fixed) {
    Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $Pc
    if (-not (Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
        New-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -NextHop $Pc | Out-Null
    }
}
Clear-DnsClientCache
$dns = (Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4).ServerAddresses
$gateway = (Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).NextHop
if ($dns -notcontains $Pc) { throw "DNS is '$dns', expected $Pc. With DHCP: run host\finish-snapshot.ps1 (or fennec-kvm.sh network) on the PC, then restart the VM." }
Write-Host "DNS: $dns   Gateway: $gateway"
Write-Host 'PASSED: the VM asks the fake internet.' -ForegroundColor Green
