# Inner-loop tests for the forum crates.
#
#   pwsh ./test-fast.ps1                    core + topic + UI (default loop)
#   pwsh ./test-fast.ps1 -Core              only fora-core's unit tests
#   pwsh ./test-fast.ps1 -Topic             only fora-topic-core's unit tests
#   pwsh ./test-fast.ps1 -Ui                only fora-ui
#   pwsh ./test-fast.ps1 -Contracts         isolated contract & delegate tests (15 crates)
#   pwsh ./test-fast.ps1 -Core -Filter foo  filtered unit tests
#   pwsh ./test-fast.ps1 -All               the whole workspace, for before a commit
param(
    [switch]$Core,
    [switch]$Topic,
    [switch]$Ui,
    [switch]$Contracts,
    [switch]$All,
    [string]$Filter = ""
)

$ErrorActionPreference = "Stop"

if (-not $env:RUSTC_WRAPPER -and (Get-Command 'sccache' -ErrorAction SilentlyContinue)) {
    $env:RUSTC_WRAPPER = 'sccache'
}
$useNextest = [bool](Get-Command 'cargo-nextest' -ErrorAction SilentlyContinue)

function Invoke-TestStep {
    param([string]$Name, [string[]]$TargetArgs)

    $runner = if ($useNextest) { "cargo nextest" } else { "cargo test" }
    Write-Host "-> $Name ($runner)" -ForegroundColor Cyan
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $argsList = if ($useNextest) {
        @("nextest", "run", "--no-fail-fast") + $TargetArgs
    } else {
        @("test") + $TargetArgs
    }
    if ($Filter) {
        if ($useNextest) {
            $argsList += "--no-tests=pass"
        }
        $argsList += $Filter
    }
    & cargo @argsList
    $code = $LASTEXITCODE
    $watch.Stop()
    Write-Host ("   {0}: {1:N1}s" -f $Name, $watch.Elapsed.TotalSeconds) -ForegroundColor DarkGray
    if ($code -ne 0) {
        Write-Host "$Name failed (exit $code)" -ForegroundColor Red
        exit $code
    }
}

function Invoke-ContractTests {
    $prevTargetDir = $env:CARGO_TARGET_DIR
    try {
        $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot "target/isolated-tests/fora-contract"
        Invoke-TestStep "fora-contract" @("--locked", "--manifest-path", "fora-contract/Cargo.toml", "--lib")
        $isolatedContracts = @(
            "fora-delegate", "fora-blob",
            "dm-contract", "dm-inbox-contract", "dm-delegate",
            "topic-contract", "section-contract", "activity-contract",
            "moderation-contract", "profile-contract", "member-contract",
            "secret-contract", "directory-contract", "vault-contract"
        )
        foreach ($dir in $isolatedContracts) {
            $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot "target/isolated-tests/$dir"
            Invoke-TestStep $dir @("--locked", "--manifest-path", "$dir/Cargo.toml")
        }
    } finally {
        if ($null -eq $prevTargetDir) {
            Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
        } else {
            $env:CARGO_TARGET_DIR = $prevTargetDir
        }
    }
}

$total = [System.Diagnostics.Stopwatch]::StartNew()
$selected = $Core -or $Topic -or $Ui -or $Contracts

if ($All) {
    Invoke-TestStep "workspace" @("--workspace")
    Invoke-TestStep "fora-ui (example-data)" @("-p", "fora-ui", "--features", "example-data")
    Invoke-ContractTests
} elseif ($selected) {
    if ($Core) { Invoke-TestStep "fora-core --lib" @("-p", "fora-core", "--lib") }
    if ($Topic) { Invoke-TestStep "fora-topic-core --lib" @("-p", "fora-topic-core", "--lib") }
    if ($Contracts) { Invoke-ContractTests }
    if ($Ui) { Invoke-TestStep "fora-ui" @("-p", "fora-ui", "--bin", "fora-ui") }
} else {
    Invoke-TestStep "fora-core --lib" @("-p", "fora-core", "--lib")
    Invoke-TestStep "fora-topic-core --lib" @("-p", "fora-topic-core", "--lib")
    Invoke-TestStep "fora-ui" @("-p", "fora-ui", "--bin", "fora-ui")
}

$total.Stop()
Write-Host ("total: {0:N1}s" -f $total.Elapsed.TotalSeconds) -ForegroundColor Green
