# Two-node smoke test for a Freenet web app.
#
# Starts two isolated nodes with fresh data directories, publishes the signed
# bundle to both and checks that each serves the app. It does not drive a
# browser: after it passes, open the app on both ports and exercise the UI.
#
# Usage:
#   pwsh ./tests/two-node-e2e.ps1
#   pwsh ./tests/two-node-e2e.ps1 -Cleanup
#   pwsh ./tests/two-node-e2e.ps1 -SkipStart   # reuse running nodes

param(
    [int]$NodeA = 7510,
    [int]$NodeB = 7512,
    [int]$NetworkA = 31338,
    [int]$NetworkB = 31339,
    [string]$SiteId = 'BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW',
    [string]$StateDir = $(
        $cfgRoot = if ($env:APPDATA) { $env:APPDATA } elseif ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
        Join-Path $cfgRoot 'fora'
    ),
    [switch]$SkipStart,
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$localAppDataDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } elseif ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $homeDir '.local/share' }
$freenet = Join-Path $localAppDataDir 'freenet/bin/freenet.exe'
if (-not (Test-Path $freenet)) {
    $cmd = Get-Command freenet -ErrorAction SilentlyContinue
    if ($cmd) { $freenet = $cmd.Source }
}

function Test-Http([string]$Url) {
    try {
        return (Invoke-WebRequest -Uri $Url -TimeoutSec 5 -UseBasicParsing).StatusCode -eq 200
    } catch {
        return $false
    }
}

function Wait-Node([int]$Port) {
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-Http "http://127.0.0.1:$Port/") { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Test-App([int]$Port) {
    return Test-Http "http://127.0.0.1:$Port/v1/contract/web/$SiteId/index.html"
}

if ($Cleanup) {
    if (($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows) {
        Get-CimInstance Win32_Process |
            Where-Object { $_.Name -eq 'freenet.exe' -and $_.CommandLine -like '*freenet-two-node-*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } else {
        & pkill -f 'freenet-two-node-' 2>$null
    }
    Get-ChildItem $localAppDataDir -Directory -Filter 'freenet-two-node-*' -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output 'Cleaned the two test nodes.'
    return
}

if (-not $SkipStart) {
    if (-not (Test-Path $freenet)) { throw "freenet not found at $freenet" }
    foreach ($spec in @(@{ Port = $NodeA; Network = $NetworkA; Name = 'A' }, @{ Port = $NodeB; Network = $NetworkB; Name = 'B' })) {
        $dir = Join-Path $localAppDataDir "freenet-two-node-$($spec.Name)"
        Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path (Join-Path $dir 'config'), (Join-Path $dir 'data'), (Join-Path $dir 'logs') | Out-Null
        $args = @(
            'network', '--is-gateway', '--skip-load-from-network',
            '--network-port', "$($spec.Network)",
            '--public-network-address', '127.0.0.1',
            '--public-network-port', "$($spec.Network)",
            '--ws-api-port', "$($spec.Port)",
            '--config-dir', (Join-Path $dir 'config'),
            '--data-dir', (Join-Path $dir 'data'),
            '--log-dir', (Join-Path $dir 'logs')
        )
        Start-Process -FilePath $freenet -ArgumentList $args | Out-Null
    }
}

$failures = @()
foreach ($port in @($NodeA, $NodeB)) {
    if (-not (Wait-Node $port)) {
        $failures += "Node on $port did not answer."
        continue
    }
    try {
        & (Join-Path $repo 'publish-only.ps1') -StateDir $StateDir -ApiPort $port
    } catch {
        $failures += "Publish to $port failed: $_"
        continue
    }
    if (-not (Test-App $port)) {
        $failures += "App is not served on $port."
        continue
    }
    Write-Output "Node $port serves the app."
}

if ($failures.Count -eq 0) {
    Write-Output ''
    Write-Output "Both isolated nodes are up and serving the web container:"
    Write-Output "  Node A: http://127.0.0.1:$NodeA/v1/contract/web/$SiteId/index.html"
    Write-Output "  Node B: http://127.0.0.1:$NodeB/v1/contract/web/$SiteId/index.html"
    Write-Output "Note: these two nodes run isolated (--skip-load-from-network) without gateway peering; configure gateways.toml to test cross-node sync."
    Write-Output "Run this script with -Cleanup when done."
} else {
    foreach ($msg in $failures) {
        Write-Warning $msg
    }
    throw "Two-node smoke test failed ($($failures.Count) node(s))."
}
