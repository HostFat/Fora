#!/usr/bin/env pwsh
# Publish the already-signed web container without rebuilding the UI.
#
# `deploy-tool deploy` runs `dx build --release` (Rust -> WASM, wasm-bindgen),
# signs the bundle, then calls `fdev publish`. When the build is already done,
# this script skips the first two steps and only sends the state.
#
# It refuses to guess: if the signed artifacts are missing, run deploy-tool.

[CmdletBinding()]
param(
    # Directory with web.contract.wasm, webapp.parameters, webapp.state.
    [string]$StateDir = $(
        $cfgRoot = if ($env:APPDATA) { $env:APPDATA } elseif ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
        Join-Path $cfgRoot 'fora'
    ),
    # Optional explicit path to fdev(.exe).
    [string]$Fdev,
    # WebSocket API port of another node (for example the Oracle tunnel on
    # 7511). Zero publishes to the default node.
    [int]$ApiPort = 0
)

$ErrorActionPreference = 'Stop'
$repoRoot = $PSScriptRoot
$isWin = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$localAppDataDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } elseif ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $homeDir '.local/share' }
$tempDir = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }

function Find-Fdev {
    param([string]$Explicit)

    $path = $null
    if ($Explicit) {
        if (-not (Test-Path $Explicit)) {
            throw "fdev not found at $Explicit"
        }
        $path = (Resolve-Path $Explicit).Path
    } else {
        $candidates = @(
            (Get-Command fdev -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
            (Join-Path $localAppDataDir 'freenet/bin/fdev.exe'),
            (Join-Path $homeDir '.cargo/bin/fdev.exe'),
            (Join-Path $homeDir '.cargo/bin/fdev'),
            (Join-Path $homeDir 'code/freenet/bin/fdev')
        ) | Where-Object { $_ -and (Test-Path $_) }

        if (-not $candidates) {
            throw "fdev not found. Install it or pass -Fdev <path>."
        }
        $path = $candidates | Select-Object -First 1
    }

    # PowerShell on Windows can treat an extensionless binary as a document.
    # Copy it to a .exe so it invokes as a native executable.
    if ($isWin -and $path -notmatch '\.exe$') {
        $copy = Join-Path $tempDir 'fdev-publish-only.exe'
        Copy-Item $path $copy -Force
        return $copy
    }
    return $path
}

$code = Join-Path $StateDir 'web.contract.wasm'
$parameters = Join-Path $StateDir 'webapp.parameters'
$state = Join-Path $StateDir 'webapp.state'
$metadata = Join-Path $StateDir 'webapp.metadata'

foreach ($file in @($code, $parameters, $state)) {
    if (-not (Test-Path $file)) {
        throw "Missing $file. Run ``pwsh ./deploy-fast.ps1`` first."
    }
}

$fdevPath = Find-Fdev -Explicit $Fdev

Write-Host "Publishing signed bundle from $StateDir"
if (Test-Path $metadata) {
    $meta = Get-Item $metadata
    Write-Host ("  build signed: {0}" -f $meta.LastWriteTime)
}

# Warn when sources changed after the last build: publish-only would send the
# previous UI. This is a warning, not a failure, because CSS-only rebuilds and
# deliberate re-publishes are valid.
$sourceRoots = @(
    'ui', 'common', 'fora-blob-core', 'dm-core', 'topic-core', 'directory-core', 'vault-core',
    'fora-contract', 'fora-delegate', 'fora-blob',
    'dm-contract', 'dm-inbox-contract', 'dm-delegate',
    'topic-contract', 'section-contract', 'activity-contract',
    'moderation-contract', 'profile-contract', 'member-contract',
    'secret-contract', 'directory-contract', 'vault-contract'
) |
    ForEach-Object { Join-Path $repoRoot $_ } |
    Where-Object { Test-Path $_ }

$newestSource = $sourceRoots |
    ForEach-Object {
        Get-ChildItem $_ -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.FullName -notmatch '[\\/](node_modules|target|dist|\.git|\.dioxus|test-results|playwright-report|blob-report)[\\/]'
            }
    } |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if ($newestSource -and (Test-Path $metadata)) {
    $meta = Get-Item $metadata
    if ($newestSource.LastWriteTime -gt $meta.LastWriteTime.AddSeconds(2)) {
        Write-Warning (("Sources changed after the last build ({0}: {1}). " +
            "Run ``pwsh ./deploy-fast.ps1`` instead.") -f `
            $newestSource.FullName, $newestSource.LastWriteTime)
    }
}

$arguments = @()
if ($ApiPort -gt 0) {
    $arguments += @('--port', "$ApiPort")
}
$arguments += @(
    'publish',
    '--code', $code,
    '--parameters', $parameters,
    'contract',
    '--state', $state
)

Write-Host "Running: $fdevPath $($arguments -join ' ')"
& $fdevPath @arguments
if ($LASTEXITCODE -ne 0) {
    throw "fdev publish failed with exit code $LASTEXITCODE"
}
