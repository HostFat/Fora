#!/usr/bin/env pwsh
# Fast deploy: build the UI once with a persistent Cargo target directory,
# sign the web container, merge the state and publish it.
#
# The slow part of `deploy-tool deploy` is `dx build --release` compiling into
# a temporary target dir on every run. This script keeps the target dir inside
# the repo so Cargo reuses compiled dependencies on the next deploy.
#
# First run is still a full build; later runs are incremental.
#
# Usage:
#   pwsh ./deploy-fast.ps1
#   pwsh ./deploy-fast.ps1 -Version 52
#   pwsh ./deploy-fast.ps1 -SkipCss
#   pwsh ./deploy-fast.ps1 -ExtraApiPorts 7511   # also publish to the Oracle tunnel

[CmdletBinding()]
param(
    # Version to sign. Defaults to the next version in the state dir.
    [int]$Version = 0,
    # Skip `npm run build:css` (only if the CSS is already up to date).
    [switch]$SkipCss,
    # Skip rebuilding the bundled contract/delegate wasm even if sources changed.
    [switch]$SkipContractBuild,
    # Use the size-optimized release profile (slower) instead of release-fast.
    [switch]$Production,
    # Use the fastest wasm-dev profile (opt-level 1, no LTO) for rapid local UI iteration.
    [switch]$DevBuild,
    # Do not touch ui/build.rs (skips forcing a UI relink when sources are unchanged).
    [switch]$SkipBuildStamp,
    # Do nothing when no source is newer than the last built bundle.
    [switch]$SkipIfUnchanged,
    # Replace the bundled blob contract even when its bytes changed. The blob
    # contract key follows the wasm, so a new build re-keys every image; keep
    # the old bundle unless this is deliberate.
    [switch]$AcceptBlobRekey,
    # Rebuild and overwrite bundled delegate wasm (`fora_delegate.wasm` and
    # `fora_dm_delegate.wasm`). Off by default because delegates are keyed by
    # their exact wasm bytes (use `wasm-tool sync` for official delegate builds
    # and register old keys in `legacy_delegates.toml` / `legacy_dm_delegates.toml`).
    [switch]$RebuildDelegates,
    # Additional WebSocket API ports to publish the signed bundle to, for
    # example a tunnel to the Oracle node (7511). The default node is always
    # published first.
    [int[]]$ExtraApiPorts = @(),
    # Bundle all 15 contract+delegate WASMs inside the UI web-container instead
    # of hosting the 13 non-delegate contracts in a separate web-container.
    [switch]$InlineAllContracts,
    # Force republishing the separate contracts web-container even when the
    # 13 contract WASM hashes have not changed.
    [switch]$PublishContractsContainer,
    [string]$StateDir = $(
        $cfgRoot = if ($env:APPDATA) { $env:APPDATA } elseif ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
        Join-Path $cfgRoot 'fora'
    ),
    [string]$ContractsStateDir = '',
    [string]$TargetDir = (Join-Path $PSScriptRoot 'target/dx-fast')
)

$ErrorActionPreference = 'Stop'
$repoRoot = $PSScriptRoot
$isWin = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$localAppDataDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } elseif ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $homeDir '.local/share' }
$tempDir = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }

function Find-Tool {
    param(
        [string]$Name,
        [string[]]$Candidates
    )
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return (Resolve-Path $candidate).Path
        }
    }
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }
    return $null
}

# PowerShell on Windows can treat an extensionless binary as a document. Copy it
# to a .exe so the call is a native executable.
function Ensure-Exe {
    param([string]$Path, [string]$Name)
    if (-not $Path -or -not $isWin) { return $Path }
    if ($Path -match '\.exe$') { return $Path }
    $copy = Join-Path $tempDir "$Name-fast-deploy.exe"
    Copy-Item $Path $copy -Force
    return $copy
}

# Assemble webapp.state = u64be(metadata len) + metadata + u64be(archive len) + archive.
function Write-WebContainerState {
    param(
        [string]$MetadataPath,
        [string]$ArchivePath,
        [string]$StatePath
    )
    $metadataBytes = [IO.File]::ReadAllBytes($MetadataPath)
    $archiveBytes = [IO.File]::ReadAllBytes($ArchivePath)
    $stream = New-Object System.IO.MemoryStream
    $writer = New-Object System.IO.BinaryWriter($stream)
    $archiveLength = New-Object System.IO.MemoryStream
    $lengthWriter = New-Object System.IO.BinaryWriter($archiveLength)
    try {
        $writer.Write([uint64]$metadataBytes.Length) # BinaryWriter is little-endian
        $writer.Flush()
        $buffer = $stream.ToArray()
        [Array]::Reverse($buffer) # only the 8-byte length so far
        $stream.SetLength(0)
        $stream.Position = 0
        $stream.Write($buffer, 0, $buffer.Length)
        $stream.Write($metadataBytes, 0, $metadataBytes.Length)

        $lengthWriter.Write([uint64]$archiveBytes.Length)
        $lengthWriter.Flush()
        $lengthBytes = $archiveLength.ToArray()
        [Array]::Reverse($lengthBytes)
        $stream.Write($lengthBytes, 0, $lengthBytes.Length)
        $stream.Write($archiveBytes, 0, $archiveBytes.Length)
        [IO.File]::WriteAllBytes($StatePath, $stream.ToArray())
    } finally {
        $lengthWriter.Dispose()
        $archiveLength.Dispose()
        $writer.Dispose()
        $stream.Dispose()
    }
}

# Create a tar.xz archive with entries relative to $SourceDir (no ./ prefix).
function New-TarXzArchive {
    param(
        [string]$SourceDir,
        [string]$ArchivePath,
        [int]$CompressionLevel
    )
    $items = Get-ChildItem $SourceDir -Force | Select-Object -ExpandProperty Name
    if (-not $items) { throw "The source directory $SourceDir is empty." }
    if (Test-Path $ArchivePath) { Remove-Item $ArchivePath -Force }
    $tarVersion = (& tar --version 2>$null) -join ' '
    if ($tarVersion -match 'bsdtar') {
        & tar -cJf $ArchivePath --options "xz:compression-level=$CompressionLevel,xz:threads=0" -C $SourceDir @items
    } else {
        $prevXzOpt = $env:XZ_OPT
        $env:XZ_OPT = "-$CompressionLevel -T0"
        try {
            & tar -cJf $ArchivePath -C $SourceDir @items
        } finally {
            $env:XZ_OPT = $prevXzOpt
        }
    }
    if ($LASTEXITCODE -ne 0) { throw "tar failed to create $ArchivePath." }
}

# dx and fdev may live outside PATH.
$dxCandidates = @(
    (Join-Path $homeDir 'code/freenet/bin/dx'),
    (Join-Path $homeDir '.cargo/bin/dx.exe'),
    (Join-Path $homeDir '.cargo/bin/dx')
)
$fdevCandidates = @(
    (Join-Path $localAppDataDir 'freenet/bin/fdev.exe'),
    (Join-Path $homeDir '.cargo/bin/fdev.exe'),
    (Join-Path $homeDir '.cargo/bin/fdev'),
    (Join-Path $homeDir 'code/freenet/bin/fdev')
)
$webContainerCandidates = @(
    (Join-Path $tempDir 'web-container-tool.exe'),
    (Join-Path $repoRoot '../freenet-shared/target/release/web-container-tool.exe'),
    (Join-Path $repoRoot '../freenet-shared/target/release/web-container-tool'),
    (Join-Path $repoRoot '../freenet-shared/web-container-tool/target/release/web-container-tool.exe'),
    (Join-Path $repoRoot '../freenet-shared/web-container-tool/target/debug/web-container-tool.exe')
)
$npmCandidates = @()
if ($env:ProgramFiles) { $npmCandidates += (Join-Path $env:ProgramFiles 'nodejs/npm.cmd') }
if ($env:APPDATA) { $npmCandidates += (Join-Path $env:APPDATA 'npm/npm.cmd') }

$dx = Find-Tool -Name 'dx' -Candidates $dxCandidates
$fdev = Find-Tool -Name 'fdev' -Candidates $fdevCandidates
$webContainerTool = Find-Tool -Name 'web-container-tool' -Candidates $webContainerCandidates
$npm = Find-Tool -Name 'npm' -Candidates $npmCandidates

if (-not $dx) { throw "dx not found. Install dioxus-cli." }
if (-not $fdev) { throw "fdev not found. Install it or run deploy-tool deploy once." }
if (-not $webContainerTool) {
    throw "web-container-tool not found. Run deploy-tool deploy once (it extracts the tool to temp), or build it from freenet-shared."
}
$dx = Ensure-Exe -Path $dx -Name 'dx'
$fdev = Ensure-Exe -Path $fdev -Name 'fdev'
$webContainerTool = Ensure-Exe -Path $webContainerTool -Name 'web-container-tool'

# The signed bundle is published at a path derived from the live contract id.
$contractWasm = Join-Path $StateDir 'web.contract.wasm'
$parameters = Join-Path $StateDir 'webapp.parameters'
$metadata = Join-Path $StateDir 'webapp.metadata'
$archive = Join-Path $StateDir 'webapp.bootstrap.tar.xz'
$state = Join-Path $StateDir 'webapp.state'
$versionFile = Join-Path $StateDir 'version'

foreach ($file in @($contractWasm, $parameters)) {
    if (-not (Test-Path $file)) {
        throw "Missing $file. Run deploy-tool initial-web-deploy first."
    }
}

$projectId = 'fora'
$deployToml = Join-Path $repoRoot 'deploy.toml'
if (Test-Path $deployToml) {
    $match = Select-String -Path $deployToml -Pattern '^\s*id\s*=\s*"([^"]+)"' |
        Select-Object -First 1
    if ($match) { $projectId = $match.Matches[0].Groups[1].Value }
}

$savedVersion = 0
if (Test-Path $versionFile) {
    $savedVersion = [int]((Get-Content $versionFile -Raw).Trim())
}
$chosenVersion = [Math]::Max($savedVersion, $Version)
if ($chosenVersion -le 0) {
    throw "Version file is missing or invalid. Pass -Version."
}

$buildProfile = if ($Production) { "release" } elseif ($DevBuild) { "wasm-dev" } else { "release-fast" }

$contractId = (& $fdev get-contract-id --code $contractWasm --parameters $parameters).Trim()
if ($LASTEXITCODE -ne 0 -or -not $contractId) {
    throw "fdev get-contract-id failed (exit $LASTEXITCODE) or returned an empty contract id."
}

Write-Host "Deploying version $chosenVersion to $contractId"
Write-Host "  target dir: $TargetDir"

# Skip the whole build and publish when nothing changed since the last bundle for the requested profile.
if ($SkipIfUnchanged -and ($Version -le 0 -or $Version -le $savedVersion)) {
    $bundleIndex = Get-ChildItem $TargetDir -Recurse -Directory -Filter 'public' -ErrorAction SilentlyContinue |
        Where-Object {
            $_.FullName -match "[\\/]$buildProfile[\\/]web[\\/]public$" -and
            (Test-Path (Join-Path $_.FullName 'index.html'))
        } |
        Sort-Object { (Get-Item (Join-Path $_.FullName 'index.html')).LastWriteTime } -Descending |
        Select-Object -First 1
    if ($bundleIndex) {
        $lastBuild = (Get-Item (Join-Path $bundleIndex.FullName 'index.html')).LastWriteTime
        $inputDirs = @(
            'ui/src', 'ui/assets', 'ui/public', 'ui/i18n', 'common/src',
            'fora-contract/src', 'fora-delegate/src',
            'fora-blob-core/src', 'fora-blob/src',
            'dm-core/src', 'dm-contract/src', 'dm-inbox-contract/src', 'dm-delegate/src',
            'topic-core/src', 'topic-contract/src',
            'section-contract/src', 'activity-contract/src',
            'moderation-contract/src', 'profile-contract/src',
            'member-contract/src', 'secret-contract/src', 'directory-core/src', 'directory-contract/src',
            'vault-core/src', 'vault-contract/src'
        ) |
            ForEach-Object { Join-Path $repoRoot $_ } |
            Where-Object { Test-Path $_ }
        $newestInput = Get-ChildItem $inputDirs -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
        $manifestPaths = @(
            'Cargo.toml',
            'Cargo.lock',
            'legacy_delegates.toml',
            'legacy_dm_delegates.toml',
            'legacy_contracts.toml',
            'ui/build.rs',
            'ui/Cargo.toml',
            'ui/Dioxus.toml',
            'ui/package.json',
            'ui/package-lock.json',
            'common/Cargo.toml',
            'fora-blob-core/Cargo.toml',
            'dm-core/Cargo.toml',
            'topic-core/Cargo.toml',
            'directory-core/Cargo.toml',
            'vault-core/Cargo.toml'
        )
        foreach ($contractDir in @(
            'fora-contract', 'fora-delegate', 'fora-blob',
            'dm-contract', 'dm-inbox-contract', 'dm-delegate',
            'topic-contract', 'section-contract', 'activity-contract',
            'moderation-contract', 'profile-contract', 'member-contract',
            'secret-contract', 'directory-contract', 'vault-contract'
        )) {
            $manifestPaths += "$contractDir/Cargo.toml"
            $manifestPaths += "$contractDir/Cargo.lock"
        }
        $rootFiles = $manifestPaths |
            ForEach-Object { Join-Path $repoRoot $_ } |
            Where-Object { Test-Path $_ }
        $newestRoot = $rootFiles |
            ForEach-Object { (Get-Item $_).LastWriteTime } |
            Sort-Object -Descending |
            Select-Object -First 1
        if ((-not $newestInput -or $newestInput.LastWriteTime -le $lastBuild) -and
            (-not $newestRoot -or $newestRoot -le $lastBuild)) {
            Write-Host "No source changes since the last $buildProfile bundle; nothing to deploy."
            return
        }
    }
}

# Fast CSS rebuild. It is cheap and keeps styles.css in sync with the source.
if (-not $SkipCss) {
    if (-not $npm) { throw "npm not found. Pass -SkipCss if the CSS is already built." }
    Write-Host "Building CSS..."
    & $npm --prefix (Join-Path $repoRoot 'ui') run build:css
    if ($LASTEXITCODE -ne 0) { throw "npm run build:css failed." }
}

New-Item -ItemType Directory -Force $TargetDir | Out-Null
$prevCargoTargetDir = $env:CARGO_TARGET_DIR
$prevWebContainerVersion = $env:WEB_CONTAINER_VERSION
$prevContractsWebContainerId = $env:CONTRACTS_WEB_CONTAINER_ID
$prevRustcWrapper = $env:RUSTC_WRAPPER
$prevProjectId = $env:PROJECT_ID
try {
$env:CARGO_TARGET_DIR = $TargetDir
$env:WEB_CONTAINER_VERSION = "$chosenVersion"
if (-not $env:RUSTC_WRAPPER -and (Get-Command 'sccache' -ErrorAction SilentlyContinue)) {
    $env:RUSTC_WRAPPER = 'sccache'
}

# Rebuild the bundled contract/delegate only when their sources or the shared
# common crate changed. The UI embeds these wasm files, so they must match the
# source. They use the same target dir as the UI build, which shares the
# compiled dependencies.
if (-not $SkipContractBuild) {
    # Delegate staleness detection and reproducible rebuilds to `wasm-tool sync --changed`
    # so `tools/wasm-tool/src/main.rs` remains the single source of truth for watched
    # sources, Cargo.toml, and Cargo.lock. Delegates are excluded unless -RebuildDelegates
    # is passed (or the WASM is missing) so unrelated changes do not re-key stored data;
    # fora-blob is similarly excluded unless -AcceptBlobRekey is passed.
    $wasmArtifacts = @(
        @{ Dest = 'fora_contract.wasm'; Package = 'fora-contract'; IsDelegate = $false },
        @{ Dest = 'fora_delegate.wasm'; Package = 'fora-delegate'; IsDelegate = $true },
        @{ Dest = 'fora_dm_delegate.wasm'; Package = 'fora-dm-delegate'; IsDelegate = $true },
        @{ Dest = 'fora_dm_contract.wasm'; Package = 'fora-dm-contract'; IsDelegate = $false },
        @{ Dest = 'fora_dm_inbox_contract.wasm'; Package = 'fora-dm-inbox-contract'; IsDelegate = $false },
        @{ Dest = 'fora_topic_contract.wasm'; Package = 'fora-topic-contract'; IsDelegate = $false },
        @{ Dest = 'fora_section_contract.wasm'; Package = 'fora-section-contract'; IsDelegate = $false },
        @{ Dest = 'fora_activity_contract.wasm'; Package = 'fora-activity-contract'; IsDelegate = $false },
        @{ Dest = 'fora_moderation_contract.wasm'; Package = 'fora-moderation-contract'; IsDelegate = $false },
        @{ Dest = 'fora_profile_contract.wasm'; Package = 'fora-profile-contract'; IsDelegate = $false },
        @{ Dest = 'fora_member_contract.wasm'; Package = 'fora-member-contract'; IsDelegate = $false },
        @{ Dest = 'fora_secret_contract.wasm'; Package = 'fora-secret-contract'; IsDelegate = $false },
        @{ Dest = 'fora_blob.wasm'; Package = 'fora-blob'; IsDelegate = $false },
        @{ Dest = 'fora_directory_contract.wasm'; Package = 'fora-directory-contract'; IsDelegate = $false },
        @{ Dest = 'fora_vault_contract.wasm'; Package = 'fora-vault-contract'; IsDelegate = $false }
    )
    $allowedPackages = @()
    foreach ($artifact in $wasmArtifacts) {
        $wasmPath = Join-Path $repoRoot "ui\public\contracts\$($artifact.Dest)"
        if ($artifact.IsDelegate -and (Test-Path $wasmPath) -and -not $RebuildDelegates) {
            continue
        }
        if ($artifact.Package -eq 'fora-blob' -and (Test-Path $wasmPath) -and -not $AcceptBlobRekey) {
            continue
        }
        if ($artifact.IsDelegate) {
            Write-Warning "Delegate rebuild enabled for $($artifact.Dest); ensure old delegate keys are registered in legacy_delegates.toml / legacy_dm_delegates.toml."
        }
        $allowedPackages += $artifact.Package
    }
    if ($allowedPackages.Count -gt 0) {
        Write-Host "Checking contract/delegate WASMs via wasm-tool sync --changed..."
        $syncArgs = @('run', '--locked', '--manifest-path', (Join-Path $repoRoot 'tools\wasm-tool\Cargo.toml'), '--', 'sync', '--changed', '--only') + $allowedPackages
        & cargo @syncArgs
        if ($LASTEXITCODE -ne 0) { throw "wasm-tool sync failed." }
    }
}

# Hybrid web-container mode (default): keep the 2 delegates inside the UI bundle
# for self-contained first-run bootstrap, and host the 13 contract WASMs in a
# dedicated Freenet web-container so UI-only updates stay ~1.1 MiB smaller.
$delegateWasmNames = @('fora_delegate.wasm', 'fora_dm_delegate.wasm')
$contractsContractId = ''
if (-not $InlineAllContracts) {
    if (-not $ContractsStateDir) {
        $ContractsStateDir = Join-Path $StateDir 'contracts-container'
    }
    New-Item -ItemType Directory -Force $ContractsStateDir | Out-Null
    $contractsCode = Join-Path $ContractsStateDir 'web.contract.wasm'
    $contractsKeyFile = Join-Path $ContractsStateDir 'web-container-keys.toml'
    $contractsParams = Join-Path $ContractsStateDir 'webapp.parameters'
    $contractsMeta = Join-Path $ContractsStateDir 'webapp.metadata'
    $contractsArchive = Join-Path $ContractsStateDir 'webapp.bootstrap.tar.xz'
    $contractsState = Join-Path $ContractsStateDir 'webapp.state'
    $contractsVersionFile = Join-Path $ContractsStateDir 'version'
    $contractsFingerprintFile = Join-Path $ContractsStateDir 'contracts.sha256'

    if (-not (Test-Path $contractsCode)) {
        Copy-Item $contractWasm $contractsCode -Force
    }
    if (-not (Test-Path $contractsKeyFile)) {
        Write-Host "Generating signing keypair for contracts web-container in $contractsKeyFile..."
        & $webContainerTool generate --output $contractsKeyFile
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool generate failed for contracts container." }
    }

    $repoContractsDir = Join-Path $repoRoot 'ui\public\contracts'
    $nonDelegateWasms = Get-ChildItem $repoContractsDir -File -Filter '*.wasm' |
        Where-Object { $delegateWasmNames -notcontains $_.Name } |
        Sort-Object Name
    if (-not $nonDelegateWasms) {
        throw "No non-delegate contract WASMs found in $repoContractsDir."
    }
    $fpLines = $nonDelegateWasms | ForEach-Object {
        $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $($_.Name)"
    }
    $contractsFingerprint = ($fpLines -join "`n")
    $savedFingerprint = if (Test-Path $contractsFingerprintFile) {
        (Get-Content $contractsFingerprintFile -Raw).Trim()
    } else {
        ''
    }

    $needsContractsPublish = $PublishContractsContainer -or
        (-not (Test-Path $contractsParams)) -or
        (-not (Test-Path $contractsState)) -or
        ($contractsFingerprint.Trim() -ne $savedFingerprint)

    if ($needsContractsPublish) {
        $contractsVersion = if (Test-Path $contractsVersionFile) {
            [int]((Get-Content $contractsVersionFile -Raw).Trim())
        } else {
            1
        }
        if ($contractsVersion -le 0) { $contractsVersion = 1 }

        $stageDir = Join-Path $tempDir ("fora-contracts-stage-" + [Guid]::NewGuid().ToString('N'))
        $stageContractsDir = Join-Path $stageDir 'contracts'
        New-Item -ItemType Directory -Force $stageContractsDir | Out-Null
        try {
            Set-Content -Path (Join-Path $stageDir 'index.html') -Value '<!doctype html><meta charset="utf-8"><title>Fora Contracts</title>' -NoNewline -Encoding utf8
            Set-Content -Path (Join-Path $stageDir 'version.txt') -Value "$contractsVersion" -NoNewline -Encoding ascii
            foreach ($wasmFile in $nonDelegateWasms) {
                Copy-Item $wasmFile.FullName (Join-Path $stageContractsDir $wasmFile.Name) -Force
            }
            Write-Host "Packing $($nonDelegateWasms.Count) contract WASMs into contracts web-container (v$contractsVersion)..."
            New-TarXzArchive -SourceDir $stageDir -ArchivePath $contractsArchive -CompressionLevel 9
        } finally {
            Remove-Item $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }

        Write-Host "Signing contracts web-container..."
        & $webContainerTool sign --key-file $contractsKeyFile --input $contractsArchive --output $contractsMeta --parameters $contractsParams --version $contractsVersion
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed for contracts container." }

        Write-WebContainerState -MetadataPath $contractsMeta -ArchivePath $contractsArchive -StatePath $contractsState
        Set-Content -Path $contractsVersionFile -Value ($contractsVersion + 1) -NoNewline -Encoding ascii
        Set-Content -Path $contractsFingerprintFile -Value $contractsFingerprint -NoNewline -Encoding ascii

        $contractsContractId = (& $fdev get-contract-id --code $contractsCode --parameters $contractsParams).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $contractsContractId) {
            throw "fdev get-contract-id failed for contracts web-container."
        }
        $contractsStateSize = (Get-Item $contractsState).Length
        Write-Host ("Publishing contracts web-container v{0} ({1:n2} MiB) to {2}..." -f $contractsVersion, ($contractsStateSize / 1MB), $contractsContractId)
        & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $ContractsStateDir -Fdev $fdev
        foreach ($apiPort in $ExtraApiPorts) {
            if ($apiPort -le 0) { continue }
            Write-Host "Publishing contracts web-container to API port $apiPort..."
            & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $ContractsStateDir -Fdev $fdev -ApiPort $apiPort
        }
    } else {
        $contractsContractId = (& $fdev get-contract-id --code $contractsCode --parameters $contractsParams).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $contractsContractId) {
            throw "fdev get-contract-id failed for existing contracts web-container."
        }
        Write-Host "Reusing up-to-date contracts web-container: $contractsContractId"
    }
    $env:CONTRACTS_WEB_CONTAINER_ID = $contractsContractId
} else {
    $env:CONTRACTS_WEB_CONTAINER_ID = ''
}

Write-Host "Building UI with profile $buildProfile (first run is a full build, later runs are incremental)..."
$buildTimer = [System.Diagnostics.Stopwatch]::StartNew()
# Touch the build script so Cargo embeds the current commit and build time even
# when only the version or a commit changed and no source file has a newer
# timestamp. Without this, dx reuses the previous wasm and About shows stale
# build details.
if (-not $SkipBuildStamp) {
    (Get-Item (Join-Path $repoRoot 'ui\build.rs')).LastWriteTime = Get-Date
}
# DWARF debug info is on by default in dx and roughly doubles the wasm. The
# published bundle does not need it. dx sets itself as RUSTC_WORKSPACE_WRAPPER;
# sccache rejects wrapping dx-fast-deploy.exe as a compiler, so clear it here.
$savedRustcWrapper = $env:RUSTC_WRAPPER
Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue
if ($Production) {
    & $dx build --package fora-ui --base-path "/v1/contract/web/$contractId/" --release --debug-symbols false
} else {
    & $dx build --package fora-ui --base-path "/v1/contract/web/$contractId/" --profile $buildProfile --debug-symbols false
}
$dxExit = $LASTEXITCODE
if ($savedRustcWrapper) { $env:RUSTC_WRAPPER = $savedRustcWrapper }
if ($dxExit -ne 0) { throw "dx build failed." }
$buildTimer.Stop()
Write-Host ("Build finished in {0:n1}s" -f $buildTimer.Elapsed.TotalSeconds)

# dx writes <target>/dx/fora-ui/<profile>/web/public.
$candidatePublicDirs = Get-ChildItem $TargetDir -Recurse -Directory -Filter 'public' -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.FullName 'index.html') }
$publicDir = $candidatePublicDirs |
    Where-Object { $_.FullName -match "[\\/]$buildProfile[\\/]web[\\/]public$" } |
    Sort-Object { (Get-Item (Join-Path $_.FullName 'index.html')).LastWriteTime } -Descending |
    Select-Object -First 1
if (-not $publicDir) {
    $publicDir = $candidatePublicDirs |
        Sort-Object { (Get-Item (Join-Path $_.FullName 'index.html')).LastWriteTime } -Descending |
        Select-Object -First 1
}
if (-not $publicDir) {
    throw "Could not find the built public directory under $TargetDir."
}
Write-Host "Bundle: $($publicDir.FullName)"

# dx leaves the hashed JS/wasm/css of every earlier build in assets/. Remove the
# ones index.html does not load: the archive would otherwise carry dozens of
# multi-megabyte wasm files.
$assetsDir = Join-Path $publicDir.FullName 'assets'
$indexHtml = Get-Content (Join-Path $publicDir.FullName 'index.html') -Raw
$currentJs = [regex]::Match($indexHtml, 'assets/(fora-ui-[A-Za-z0-9]+\.js)').Groups[1].Value
$currentCss = [regex]::Match($indexHtml, 'assets/(styles-[A-Za-z0-9]+\.css)').Groups[1].Value
if ($currentJs) {
    $currentJsPath = Join-Path $assetsDir $currentJs
    $jsText = Get-Content $currentJsPath -Raw
    $currentWasm = [regex]::Match($jsText, 'fora-ui_bg-[A-Za-z0-9]+\.wasm').Value
    $stale = Get-ChildItem $assetsDir -File | Where-Object {
        ($_.Name -like 'fora-ui-*.js' -and $_.Name -ne $currentJs) -or
        ($currentWasm -and $_.Name -like 'fora-ui_bg-*.wasm' -and $_.Name -ne $currentWasm) -or
        ($currentCss -and $_.Name -like 'styles-*.css' -and $_.Name -ne $currentCss)
    }
    if ($stale) {
        $freed = ($stale | Measure-Object Length -Sum).Sum
        $stale | Remove-Item -Force
        Write-Host ("Removed {0} stale bundle files ({1:n0} MB)." -f $stale.Count, ($freed / 1MB))
    }
}

# In hybrid mode, keep only the 2 delegate WASMs inside the UI web-container
# (self-contained first-run bootstrap) and omit the 13 contract WASMs that are
# served on demand from $contractsContractId.
if (-not $InlineAllContracts -and $contractsContractId) {
    $bundleContractsDir = Join-Path $publicDir.FullName 'contracts'
    if (Test-Path $bundleContractsDir) {
        $toStrip = Get-ChildItem $bundleContractsDir -File -Filter '*.wasm' |
            Where-Object { $delegateWasmNames -notcontains $_.Name }
        if ($toStrip) {
            $strippedBytes = ($toStrip | Measure-Object Length -Sum).Sum
            $toStrip | Remove-Item -Force
            Write-Host ("Hybrid mode: omitted {0} contract WASMs ({1:n2} MiB raw) from UI bundle; hosted at {2}." -f $toStrip.Count, ($strippedBytes / 1MB), $contractsContractId)
        }
    }
}

# Publish a tiny version marker so connected clients can detect updates even
# after sleep/reconnect without downloading the full web-container state.
Set-Content -Path (Join-Path $publicDir.FullName 'version.txt') -Value "$chosenVersion" -NoNewline -Encoding ascii

# Build the tar.xz exactly like deploy-tool: entries relative to public, no ./.
# For local dev deploys use fast multi-threaded xz (level 1, all cores);
# production keeps the maximum size-focused compression (level 9).
$compressionLevel = if ($Production) { 9 } else { 1 }
New-TarXzArchive -SourceDir $publicDir.FullName -ArchivePath $archive -CompressionLevel $compressionLevel

Write-Host "Signing web container..."
$env:PROJECT_ID = $projectId
& $webContainerTool sign --input $archive --output $metadata --parameters $parameters --version $chosenVersion
if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed." }

Write-WebContainerState -MetadataPath $metadata -ArchivePath $archive -StatePath $state

# Match deploy-tool: reserve the version even if the publish below fails.
Set-Content -Path $versionFile -Value ($chosenVersion + 1)

Write-Host "Publishing..."
& (Join-Path $repoRoot 'publish-only.ps1') -StateDir $StateDir -Fdev $fdev

foreach ($apiPort in $ExtraApiPorts) {
    if ($apiPort -le 0) { continue }
    Write-Host "Publishing to API port $apiPort..."
    & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $StateDir -Fdev $fdev -ApiPort $apiPort
}

Write-Host "Deployed version $chosenVersion."
} finally {
    if ($null -eq $prevCargoTargetDir) { Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue } else { $env:CARGO_TARGET_DIR = $prevCargoTargetDir }
    if ($null -eq $prevWebContainerVersion) { Remove-Item Env:WEB_CONTAINER_VERSION -ErrorAction SilentlyContinue } else { $env:WEB_CONTAINER_VERSION = $prevWebContainerVersion }
    if ($null -eq $prevContractsWebContainerId) { Remove-Item Env:CONTRACTS_WEB_CONTAINER_ID -ErrorAction SilentlyContinue } else { $env:CONTRACTS_WEB_CONTAINER_ID = $prevContractsWebContainerId }
    if ($null -eq $prevRustcWrapper) { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue } else { $env:RUSTC_WRAPPER = $prevRustcWrapper }
    if ($null -eq $prevProjectId) { Remove-Item Env:PROJECT_ID -ErrorAction SilentlyContinue } else { $env:PROJECT_ID = $prevProjectId }
}
