# Build one unsigned Sealrun MSI (phase 3, issue #43).
#
# Usage:
#   build-msi.ps1 -Version 0.1.0 -Arch amd64 -BinDir <dir with sealrun.exe + sealrun-helper.exe for -Arch> -OutDir <dir>
#
# WiX Toolset 5.0.2 must be on PATH (CI installs it as a
# pinned dotnet tool; see .github/workflows/ci.yml). The
# script stages the binaries, the Linux example files
# (single source: packaging/linux/examples, copied here so
# both platforms ship byte-identical examples) and the
# helper state seed, then runs wix build. It prints the
# artefact path, its SHA-256 and the UNSIGNED label.
# No signing is performed and no identity is invented
# (amendment G').
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][ValidateSet('amd64', 'arm64')][string]$Arch,
    [Parameter(Mandatory = $true)][string]$BinDir,
    [Parameter(Mandatory = $true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

$wixArch = if ($Arch -eq 'amd64') { 'x64' } else { 'arm64' }
$stage = Join-Path $PSScriptRoot "build\stage-$Arch"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'bin') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'examples\helper') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'seed') | Out-Null

Copy-Item (Join-Path $BinDir 'sealrun.exe') (Join-Path $stage 'bin\sealrun.exe')
Copy-Item (Join-Path $BinDir 'sealrun-helper.exe') (Join-Path $stage 'bin\sealrun-helper.exe')

$linuxExamples = Join-Path $PSScriptRoot '..\linux\examples'
foreach ($name in @('config.yaml.example', 'policy.yaml.example', 'operator-trust.json.example', 'update-trust.json.example', 'revocations-emergency.json.example')) {
    Copy-Item (Join-Path $linuxExamples $name) (Join-Path $stage "examples\$name")
}
foreach ($name in @('allowlist.json.example', 'operator-trust.json.example', 'revocations-emergency.json.example', 'update-trust.json.example', 'revocations-update.json.example')) {
    Copy-Item (Join-Path $linuxExamples "helper\$name") (Join-Path $stage "examples\helper\$name")
}
Copy-Item (Join-Path $PSScriptRoot 'seed\state.json') (Join-Path $stage 'seed\state.json')

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = Join-Path $OutDir "sealrun-$Version-windows-$Arch-unsigned.msi"
$sources = @('sealrun.wxs', 'services.wxs', 'acls.wxs', 'eventlog.wxs') | ForEach-Object { Join-Path $PSScriptRoot $_ }
&wix build @sources -arch $wixArch -d "ProductVersion=$Version" -d "StageDir=$stage" -o $out
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }
# The MSI embeds its cab; drop linker byproducts so the
# output directory holds exactly the artefact.
Get-ChildItem $OutDir -Filter '*.wixpdb' -ErrorAction SilentlyContinue | Remove-Item -Force
Get-ChildItem $OutDir -Filter 'cab*.cab' -ErrorAction SilentlyContinue | Remove-Item -Force
$hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "UNSIGNED MSI: $out"
Write-Host "SHA256: $hash"
