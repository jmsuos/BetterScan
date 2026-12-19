# Bouwt BetterScan als losse .exe-bestanden in .\dist
# Gebruik:  .\publish.ps1            (vereist .NET 8 runtime op de pc)
#           .\publish.ps1 -SelfContained   (werkt zonder geïnstalleerde .NET, groter bestand)
param([switch]$SelfContained)

$ErrorActionPreference = 'Stop'
$sc = if ($SelfContained) { 'true' } else { 'false' }
$out = Join-Path $PSScriptRoot 'dist'

if (Get-Process BetterScan, bscan -ErrorAction SilentlyContinue) {
    throw "Sluit BetterScan (en bscan) eerst af; de .exe in dist is nu vergrendeld."
}
dotnet publish "$PSScriptRoot\src\BetterScan.App\BetterScan.App.csproj" -c Release -r win-x64 --self-contained $sc `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o $out
if ($LASTEXITCODE -ne 0) { throw "Publiceren van de app is mislukt." }
dotnet publish "$PSScriptRoot\src\BetterScan.Cli\BetterScan.Cli.csproj" -c Release -r win-x64 --self-contained $sc `
    -p:PublishSingleFile=true -p:DebugType=none -o $out
if ($LASTEXITCODE -ne 0) { throw "Publiceren van bscan is mislukt." }

Write-Host "`nKlaar: $out\BetterScan.exe (GUI) en $out\bscan.exe (commandoregel)" -ForegroundColor Green
