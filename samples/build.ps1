# Builds every test sample with the C# compiler included in Windows (no download needed).
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\samples\build.ps1
$ErrorActionPreference = 'Stop'
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
foreach ($source in Get-ChildItem "$PSScriptRoot\source\*_*.cs") {
    & $csc /nologo /optimize /r:System.Management.dll "/out:$PSScriptRoot\$($source.BaseName).exe" $source.FullName "$PSScriptRoot\source\Lab.cs"
    if ($LASTEXITCODE) { throw "Could not build $($source.Name)" }
    Write-Host "Built $($source.BaseName).exe"
}
# The harmless program the fake internet sends when a sample downloads one.
$standIn = Join-Path (Split-Path $PSScriptRoot) 'host\fake_files\second_stage.exe'
& $csc /nologo /optimize "/out:$standIn" "$PSScriptRoot\stand-in\second_stage.cs"
if ($LASTEXITCODE) { throw 'Could not build the stand-in program' }
Write-Host "Built $standIn"
