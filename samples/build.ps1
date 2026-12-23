# Builds every test sample with the C# compiler included in Windows (no download needed).
#   powershell -ExecutionPolicy Bypass -File C:\sandbox\samples\build.ps1
$ErrorActionPreference = 'Stop'
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
foreach ($source in Get-ChildItem "$PSScriptRoot\source\*_*.cs") {
    & $csc /nologo /optimize /r:System.Management.dll "/out:$PSScriptRoot\$($source.BaseName).exe" $source.FullName "$PSScriptRoot\source\Lab.cs"
    if ($LASTEXITCODE) { throw "Could not build $($source.Name)" }
    Write-Host "Built $($source.BaseName).exe"
}
