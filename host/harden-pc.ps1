#Requires -RunAsAdministrator
# Closes the ways a program in the VM could reach this PC over the host-only network.
# Run once, in PowerShell as administrator. Safe to run again. -Undo puts everything back.
#
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\host\harden-pc.ps1
#
# What it changes, on the VirtualBox host-only adapter (192.168.56.1) only:
#   - unbinds file sharing, the network client, IPv6 and network discovery from it, and turns
#     off NetBIOS on it: this PC then never answers or asks names there, and never tries to
#     sign in to the VM (that is how a password hash would leak);
#   - firewall: from the VM, only the agent (TCP 8000), the fake internet (DNS, HTTP, HTTPS and the
#     ports in fakenet.py) and ping stay open; this PC never opens connections to the VM. Replies
#     to the VM's own connections still flow.
param([switch]$Undo)
$ErrorActionPreference = 'Stop'
$HostIp = '192.168.56.1'
$VMs = '192.168.56.2-192.168.56.254'
$Group = 'Sandbox isolation'
# Keep in step with fakenet.py: 8000 is the agent, the rest the fake internet.
$OpenTcp = 21, 25, 80, 110, 143, 443, 465, 587, 993, 995, 1080, 1337, 4444, 5555, 6667, 8000, 8080, 8443, 8888, 9001, 31337
$OpenUdp = 53
$Bindings = 'ms_server', 'ms_msclient', 'ms_tcpip6', 'ms_lltdio', 'ms_rspndr', 'ms_lldp'

$address = Get-NetIPAddress -IPAddress $HostIp -ErrorAction SilentlyContinue
if (-not $address) { throw "No network adapter has $HostIp. Is VirtualBox's host-only adapter there?" }
$alias = $address.InterfaceAlias
$adapter = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($address.InterfaceIndex)"
Write-Host "Host-only adapter: $alias"

Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Undo) {
    Enable-NetAdapterBinding -Name $alias -ComponentID $Bindings
    Invoke-CimMethod -InputObject $adapter -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]0 } | Out-Null
    Write-Host 'Undone: bindings, NetBIOS and the isolation firewall rules are back to normal.' -ForegroundColor Yellow
    exit
}

Write-Host '[1/3] Unbind file sharing, the network client, IPv6 and discovery from the adapter'
Disable-NetAdapterBinding -Name $alias -ComponentID $Bindings

Write-Host '[2/3] NetBIOS off on the adapter'
$result = Invoke-CimMethod -InputObject $adapter -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 }
if ($result.ReturnValue -notin 0, 1) { throw "Could not turn NetBIOS off (code $($result.ReturnValue))" }

Write-Host '[3/3] Firewall: only the agent and the fake internet are open to the VM'
function Get-Closed($open) {  # the port ranges between the open ports, as the firewall wants them
    $ranges, $start = @(), 1
    foreach ($port in ($open | Sort-Object)) {
        if ($port -gt $start) { $ranges += if ($port - 1 -eq $start) { "$start" } else { "$start-$($port - 1)" } }
        $start = $port + 1
    }
    if ($start -le 65535) { $ranges += "$start-65535" }
    $ranges
}
# Block rules win over every allow rule, whichever program made it (games, Steam, Node.js ...).
$common = @{ Group = $Group; InterfaceAlias = $alias; RemoteAddress = $VMs; Profile = 'Any'; Action = 'Block' }
New-NetFirewallRule @common -DisplayName 'Sandbox isolation - VM to PC, other TCP ports' -Direction Inbound `
    -Protocol TCP -LocalPort (Get-Closed $OpenTcp) | Out-Null
New-NetFirewallRule @common -DisplayName 'Sandbox isolation - VM to PC, other UDP ports' -Direction Inbound `
    -Protocol UDP -LocalPort (Get-Closed $OpenUdp) | Out-Null
$allow = @{ Group = $Group; InterfaceAlias = $alias; RemoteAddress = $VMs; Profile = 'Any'; Action = 'Allow'; Direction = 'Inbound' }
New-NetFirewallRule @allow -DisplayName 'Sandbox isolation - agent and fake internet, TCP' -Protocol TCP `
    -LocalAddress $HostIp -LocalPort $OpenTcp | Out-Null
New-NetFirewallRule @allow -DisplayName 'Sandbox isolation - fake internet DNS' -Protocol UDP `
    -LocalAddress $HostIp -LocalPort $OpenUdp | Out-Null
New-NetFirewallRule @common -DisplayName 'Sandbox isolation - PC to VM, everything' -Direction Outbound | Out-Null

Write-Host 'Check:'
$left = Get-NetAdapterBinding -Name $alias | Where-Object Enabled | ForEach-Object ComponentID
Write-Host "  still bound: $($left -join ', ')  (TCP/IPv4 and VirtualBox's own driver are needed)"
$netbios = (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($address.InterfaceIndex)").TcpipNetbiosOptions
Write-Host "  NetBIOS: $(if ($netbios -eq 2) { 'off' } else { "NOT off ($netbios)" })"
Get-NetFirewallRule -Group $Group | ForEach-Object { Write-Host "  firewall: $($_.DisplayName)" }
Write-Host 'PASSED. Start main.py and run a scan: the agent must still connect.' -ForegroundColor Green
