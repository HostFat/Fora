#!/usr/bin/env pwsh
# Run the Playwright UI tests against the Dioxus example-data build or the
# local Freenet real node.
#
#   pwsh ./test-e2e.ps1
#   pwsh ./test-e2e.ps1 -Project chromium
#   pwsh ./test-e2e.ps1 -Project chromium -SkipBuild -Grep "moderation"
#   pwsh ./test-e2e.ps1 -RealNode
#   pwsh ./test-e2e.ps1 -RealNode -Grep "page"
#   pwsh ./test-e2e.ps1 -Headed
#
# Playwright runs tests/serve-example.mjs: it builds the UI with
# example-data,no-sync, serves the static bundle on port 8082, runs the tests
# and stops the server. If a server is already listening on the port,
# Playwright reuses it. Pass -SkipBuild to reuse an existing built bundle.
param(
    [string]$Project = "",
    [string]$Grep = "",
    [string]$Spec = "",
    [switch]$Headed,
    [switch]$SkipBuild,
    [switch]$RealNode,
    [string]$RealNodeUrl = "http://127.0.0.1:7509/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/index.html",
    [int]$Port = 8082
)

$ErrorActionPreference = "Stop"
$repo = $PSScriptRoot
$tests = Join-Path $repo "ui/tests"
$isWin = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$tempDir = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }

function Find-Tool {
    param([string]$Name, [string[]]$Candidates)
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return (Resolve-Path $candidate).Path
        }
    }
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    return $null
}

function Ensure-Exe {
    param([string]$Path)
    if (-not $Path -or -not $isWin) { return $Path }
    if ($Path -match '\.exe$') { return $Path }
    $copy = Join-Path $tempDir "dx-e2e.exe"
    Copy-Item $Path $copy -Force
    return $copy
}

if (-not (Test-Path (Join-Path $tests 'node_modules'))) {
    Write-Host "Installing Playwright test dependencies..." -ForegroundColor Cyan
    Push-Location $tests
    try { & npm install --no-audit --no-fund } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "npm install failed." }
}

if ($RealNode) {
    $env:FORA_REAL_NODE_URL = $RealNodeUrl
    Push-Location $tests
    try {
        Write-Host "Running real-node Playwright against $RealNodeUrl..." -ForegroundColor Cyan
        $arguments = @('playwright', 'test', '-c', 'playwright.real-node.config.ts')
        if ($Spec) { $arguments += $Spec }
        if ($Grep) { $arguments += @('-g', $Grep) }
        if ($Headed) { $arguments += '--headed' }
        & npx @arguments
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    exit $code
}

$dx = Find-Tool -Name 'dx' -Candidates @(
    (Join-Path $homeDir 'code/freenet/bin/dx'),
    (Join-Path $homeDir '.cargo/bin/dx.exe'),
    (Join-Path $homeDir '.cargo/bin/dx')
)
if (-not $dx -and -not $SkipBuild) {
    throw "dx not found. Install dioxus-cli (or pass -SkipBuild to reuse an existing bundle)."
}
if ($dx) {
    $dx = Ensure-Exe -Path $dx
    $env:DX_BIN = $dx
} else {
    Remove-Item Env:DX_BIN -ErrorAction SilentlyContinue
}

# Playwright's webServer runs tests/serve-example.mjs, which builds with this
# dx and then serves the static bundle. Building before serving removes the
# dev server's "app is being rebuilt" race.
$env:PORT = "$Port"
$env:PLAYWRIGHT_BASE_URL = "http://localhost:$Port"
if ($SkipBuild) {
    $env:SKIP_DX_BUILD = "1"
} else {
    Remove-Item Env:SKIP_DX_BUILD -ErrorAction SilentlyContinue
}

Push-Location $tests
try {
    Write-Host "Running Playwright (server managed by Playwright)..." -ForegroundColor Cyan
    $arguments = @('playwright', 'test')
    if ($Project) { $arguments += "--project=$Project" }
    if ($Grep) { $arguments += @('-g', $Grep) }
    if ($Headed) { $arguments += '--headed' }
    if ($Spec) { $arguments += $Spec }
    & npx @arguments
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}

exit $code
