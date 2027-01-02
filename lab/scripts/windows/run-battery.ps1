# run-battery.ps1 - inventory battery over `sealrun run` (lab, issue #75).
# Runs the twelve phase-4A inventory commands plus system.info
# (bonus) sequentially, capturing each stdout envelope JSON to
# <OutDir>\<command>.json and each exit code to <command>.exit.
# Parameter sets come from -ParamsFile: a JSON object mapping
# command id -> params object (missing command = {}). Operator
# supplied params are required in practice for service.status
# (service_name) and any logs.query source pinning; with {} the
# command's compiled defaults apply and any refusal is captured
# honestly. PS 5.1 compatible.
param(
    [Parameter(Mandatory = $true)][string]$SealrunExe,
    [string]$WorkDir = '',
    [string]$OutDir = '',
    [string]$Catalogue = '',
    [string]$TrustDir = '',
    [string]$Policy = '',
    [string]$StateDir = '',
    [string]$AuditLog = '',
    [string]$ParamsFile = ''
)
$ErrorActionPreference = 'Continue'
if (-not $WorkDir) { $WorkDir = (Get-Location).Path }
if (-not $OutDir) { $OutDir = Join-Path $WorkDir 'battery' }
if (-not $StateDir) { $StateDir = Join-Path $WorkDir 'state' }
if (-not $AuditLog) { $AuditLog = Join-Path $StateDir 'audit.log' }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

$paramsMap = $null
if ($ParamsFile -and (Test-Path $ParamsFile)) {
    $paramsMap = Get-Content $ParamsFile -Raw | ConvertFrom-Json
    Write-Host ("params file: " + $ParamsFile)
} else {
    Write-Host 'params file: (none, all commands use {})'
}

function Get-CommandParams {
    param([string]$Command)
    if ($null -ne $paramsMap -and ($paramsMap.PSObject.Properties.Name -contains $Command)) {
        $p = $paramsMap.$Command
        # An empty params object serialises to the literal {}
        # (ConvertTo-Json on an empty PSCustomObject emits a
        # newline/'@{}' shape on PS 5.1, never a valid params
        # argument); null/missing is {} too.
        if ($null -eq $p) { return '{}' }
        $names = @($p.PSObject.Properties.Name)
        if ($names.Count -eq 0) { return '{}' }
        return ($p | ConvertTo-Json -Compress -Depth 10)
    }
    return '{}'
}

# Write a text file as UTF-8 WITHOUT BOM (PS 5.1 Set-Content
# -Encoding UTF8 writes a BOM). Envelope JSON must stay
# byte-clean for downstream strict parsers.
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Write-NoBom {
    param([string]$Path, [string]$Text)
    [IO.File]::WriteAllText($Path, $Text, $utf8NoBom)
}

$commands = @(
    'system.info',
    'system.resources',
    'storage.volumes',
    'network.interfaces',
    'service.list',
    'service.status',
    'process.list',
    'software.inventory',
    'updates.pending',
    'security.posture',
    'certificates.inventory',
    'session.list',
    'logs.query'
)

foreach ($cmd in $commands) {
    $pj = Get-CommandParams $cmd
    Write-Host ("=== " + $cmd + " params=" + $pj + " ===")
    $cliArgs = @('run', $cmd, '--params', $pj)
    if ($Catalogue) { $cliArgs += @('--catalogue', $Catalogue) }
    if ($TrustDir) { $cliArgs += @('--trust-dir', $TrustDir) }
    if ($Policy) { $cliArgs += @('--policy', $Policy) }
    if ($StateDir) { $cliArgs += @('--state-dir', $StateDir) }
    if ($AuditLog) { $cliArgs += @('--audit-log', $AuditLog) }
    $envelope = & $SealrunExe @cliArgs
    $code = $LASTEXITCODE
    $envelopeText = (@($envelope) -join "`n")
    if ($envelopeText) { $envelopeText += "`n" }
    Write-NoBom -Path (Join-Path $OutDir ($cmd + '.json')) -Text $envelopeText
    Write-NoBom -Path (Join-Path $OutDir ($cmd + '.exit')) -Text ([string]$code + "`n")
    Write-Host ($cmd + " exit=" + $code)
}
Write-Host ("battery done; envelopes under " + $OutDir)
