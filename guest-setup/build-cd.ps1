# Builds host\data\guest-setup.iso, the virtual CD that carries our files into the VM.
# Run it on the PC again after changing anything in guest-setup or agent.
#
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\guest-setup\build-cd.ps1
#
# A running VM keeps its CD file open. Then pass another name, for example
# -Name guest-setup-2.iso, and insert that file into the VM's drive instead.

param([string]$Name = 'guest-setup.iso')
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot
$Data = Join-Path $Root 'host\data'
$TokenFile = Join-Path $Data 'agent-token.txt'
$Iso = Join-Path $Data $Name
$Files = Join-Path $Data 'cd'

# The token is made once and kept, so an agent already in the VM keeps working.
New-Item -ItemType Directory -Force $Data | Out-Null
if (-not (Test-Path $TokenFile)) {
    [IO.File]::WriteAllText($TokenFile, [guid]::NewGuid().ToString('N'))
}

if (Test-Path $Files) { Remove-Item $Files -Recurse }
New-Item -ItemType Directory "$Files\agent" | Out-Null
'setup.ps1', 'sysmon-config.xml', 'install-agent.ps1', 'prepare-snapshot.ps1', 'network.ps1', 'update-vm.ps1', 'defender.ps1', 'sysmon.ps1' |
    ForEach-Object { Copy-Item (Join-Path $PSScriptRoot $_) $Files }
Get-ChildItem "$Root\agent\*.py" -Exclude test_* | Copy-Item -Destination "$Files\agent"
# The fake internet's certificate authority, for the VM to trust (made once, kept like the token).
$Python = Join-Path $Root 'host\.venv\Scripts\python.exe'
& $Python (Join-Path $Root 'host\fakenet.py') make-ca | Out-Null
$Ca = Join-Path $Data 'fakenet\ca.crt'
if (Test-Path $Ca) { Copy-Item $Ca "$Files\fakenet-ca.crt" } else { Write-Warning 'No fake internet certificate: HTTPS will show server names only.' }
@{ channel = 'http'; host_url = 'http://192.168.56.1:8000'; token = [IO.File]::ReadAllText($TokenFile).Trim(); sysmon_service = 'SvcHelper64' } |
    ConvertTo-Json | Set-Content "$Files\agent\config.json" -Encoding UTF8

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class IsoWriter {
    public static void Save(object source, string path) {
        IStream input = (IStream)source;
        byte[] buffer = new byte[65536];
        IntPtr count = Marshal.AllocHGlobal(4);
        try {
            using (FileStream output = File.Create(path)) {
                while (true) {
                    input.Read(buffer, buffer.Length, count);
                    int n = Marshal.ReadInt32(count);
                    if (n == 0) break;
                    output.Write(buffer, 0, n);
                }
            }
        } finally { Marshal.FreeHGlobal(count); }
    }
}
'@
$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate = 3  # ISO9660 + Joliet, which keeps long file names
$image.VolumeName = 'SANDBOX'
$image.Root.AddTree($Files, $false)
[IsoWriter]::Save($image.CreateResultImage().ImageStream, $Iso)
Write-Host "Built $Iso"
