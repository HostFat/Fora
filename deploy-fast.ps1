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
    # Skip rebuilding the UI WASM with dx and reuse the existing built bundle in $TargetDir.
    [switch]$SkipBuild,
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
    # Keep fora-ui_bg-*.wasm inside the main UI web-container instead of
    # splitting it across immutable ~0.85 MiB chunk web-containers.
    [switch]$InlineUiWasm,
    # Number of chunks to split fora-ui_bg-*.wasm into when chunked mode is active.
    [int]$UiWasmChunkCount = 5,
    # Force republishing UI WASM chunks even when the compiled UI WASM hash matches cache.
    [switch]$PublishUiChunks,
    # Publish a frozen, truly immutable snapshot under a brand-new throwaway
    # Ed25519 key (and ephemeral contracts container unless -InlineAllContracts),
    # then permanently destroy all ephemeral private keys. Leaves the rolling
    # web-container keys, version counter, and StateDir completely untouched.
    [switch]$ImmutableRelease,
    # Set deterministic SOURCE_DATE_EPOCH and CARGO_ENCODED_RUSTFLAGS path
    # remapping so `fora-ui_bg.wasm` matches GitHub Actions reproducible builds
    # (enabled automatically by -ImmutableRelease).
    [switch]$Reproducible,
    # Optional explicit path to web.contract.wasm (useful with -ImmutableRelease
    # on a machine without an existing rolling $StateDir).
    [string]$WebContractWasm = '',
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
$contractWasm = if ($WebContractWasm) { $WebContractWasm } else { Join-Path $StateDir 'web.contract.wasm' }
$immutableWorkDir = $null
$immutableKeyFile = $null
$parameters = Join-Path $StateDir 'webapp.parameters'
$metadata = Join-Path $StateDir 'webapp.metadata'
$archive = Join-Path $StateDir 'webapp.bootstrap.tar.xz'
$state = Join-Path $StateDir 'webapp.state'
$versionFile = Join-Path $StateDir 'version'

if (-not (Test-Path $contractWasm)) {
    throw "Missing $contractWasm. Run deploy-tool initial-web-deploy once or pass -WebContractWasm."
}

$projectId = 'fora'
$deployToml = Join-Path $repoRoot 'deploy.toml'
if (Test-Path $deployToml) {
    $match = Select-String -Path $deployToml -Pattern '^\s*id\s*=\s*"([^"]+)"' |
        Select-Object -First 1
    if ($match) { $projectId = $match.Matches[0].Groups[1].Value }
}

$buildProfile = if ($Production) { "release" } elseif ($DevBuild) { "wasm-dev" } else { "release-fast" }
$savedVersion = 0

if ($ImmutableRelease) {
    $chosenVersion = if ($Version -gt 0) { $Version } else { 1 }
    $immutableWorkDir = Join-Path $tempDir ("fora-immutable-" + [Guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Force $immutableWorkDir | Out-Null
        $immutableKeyFile = Join-Path $immutableWorkDir 'web-container-keys.toml'
        $parameters = Join-Path $immutableWorkDir 'webapp.parameters'
        $metadata = Join-Path $immutableWorkDir 'webapp.metadata'
        $archive = Join-Path $immutableWorkDir 'webapp.bootstrap.tar.xz'
        $state = Join-Path $immutableWorkDir 'webapp.state'
        Copy-Item $contractWasm (Join-Path $immutableWorkDir 'web.contract.wasm') -Force

        # Generate a single-use Ed25519 keypair and derive its contract ID BEFORE
        # `dx build` so `--base-path /v1/contract/web/<ID>/` matches the final ID.
        & $webContainerTool generate --output $immutableKeyFile
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool generate failed for immutable release." }
        $probeDir = Join-Path $immutableWorkDir 'probe'
        $probeArchive = Join-Path $immutableWorkDir 'probe.tar.xz'
        $probeMeta = Join-Path $immutableWorkDir 'probe.metadata'
        New-Item -ItemType Directory -Force $probeDir | Out-Null
        Set-Content -Path (Join-Path $probeDir 'index.html') -Value '<!doctype html>' -NoNewline -Encoding utf8
        New-TarXzArchive -SourceDir $probeDir -ArchivePath $probeArchive -CompressionLevel 1
        & $webContainerTool sign --key-file $immutableKeyFile --input $probeArchive --output $probeMeta --parameters $parameters --version $chosenVersion
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign (parameter derivation) failed for immutable release." }
        Remove-Item $probeDir, $probeArchive, $probeMeta -Recurse -Force -ErrorAction SilentlyContinue

        $contractId = (& $fdev get-contract-id --code $contractWasm --parameters $parameters).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $contractId) {
            throw "fdev get-contract-id failed for immutable release (exit $LASTEXITCODE)."
        }
        Write-Host "Publishing IMMUTABLE release (version $chosenVersion, ephemeral burn-key) to $contractId"
        Write-Host "  target dir: $TargetDir"
    } catch {
        Remove-Item $immutableWorkDir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
} else {
    if (-not (Test-Path $parameters)) {
        throw "Missing $parameters. Run deploy-tool initial-web-deploy first."
    }
    if (Test-Path $versionFile) {
        $savedVersion = [int]((Get-Content $versionFile -Raw).Trim())
    }
    $chosenVersion = [Math]::Max($savedVersion, $Version)
    if ($chosenVersion -le 0) {
        throw "Version file is missing or invalid. Pass -Version."
    }
    $contractId = (& $fdev get-contract-id --code $contractWasm --parameters $parameters).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $contractId) {
        throw "fdev get-contract-id failed (exit $LASTEXITCODE) or returned an empty contract id."
    }
    Write-Host "Deploying version $chosenVersion to $contractId"
    Write-Host "  target dir: $TargetDir"
}

# Skip the whole build and publish when nothing changed since the last bundle for the requested profile.
if (-not $ImmutableRelease -and $SkipIfUnchanged -and ($Version -le 0 -or $Version -le $savedVersion)) {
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
            'vault-core/src', 'vault-contract/src',
            'media-v2-core/src', 'media-v2-contract/src',
            'imageboard-core/src', 'imageboard-contract/src'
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
            'vault-core/Cargo.toml',
            'media-v2-core/Cargo.toml',
            'imageboard-core/Cargo.toml'
        )
        foreach ($contractDir in @(
            'fora-contract', 'fora-delegate', 'fora-blob',
            'dm-contract', 'dm-inbox-contract', 'dm-delegate',
            'topic-contract', 'section-contract', 'activity-contract',
            'moderation-contract', 'profile-contract', 'member-contract',
            'secret-contract', 'directory-contract', 'vault-contract',
            'media-v2-contract', 'imageboard-contract'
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
$prevSourceDateEpoch = $env:SOURCE_DATE_EPOCH
$prevReproducibleBuild = $env:REPRODUCIBLE_BUILD
$prevCargoEncodedRustflags = $env:CARGO_ENCODED_RUSTFLAGS
try {
$env:CARGO_TARGET_DIR = $TargetDir
$env:WEB_CONTAINER_VERSION = "$chosenVersion"
if ($ImmutableRelease -or $Reproducible) {
    $gitEpoch = (& git -C $repoRoot log -1 --format=%ct 2>$null)
    if ($LASTEXITCODE -eq 0 -and $gitEpoch) {
        $env:SOURCE_DATE_EPOCH = $gitEpoch.Trim()
    }
    $env:REPRODUCIBLE_BUILD = '1'
    $cargoHomePath = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $homeDir '.cargo' }
    $rustupHomePath = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $homeDir '.rustup' }
    $remapPairs = @(
        "--remap-path-prefix=$cargoHomePath=/cargo",
        "--remap-path-prefix=$($cargoHomePath -replace '\\', '/')=/cargo",
        "--remap-path-prefix=$rustupHomePath=/rustup",
        "--remap-path-prefix=$($rustupHomePath -replace '\\', '/')=/rustup",
        "--remap-path-prefix=$repoRoot=/build",
        "--remap-path-prefix=$($repoRoot -replace '\\', '/')=/build"
    )
    $env:CARGO_ENCODED_RUSTFLAGS = ($remapPairs -join ([char]0x1f))
}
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
        @{ Dest = 'fora_vault_contract.wasm'; Package = 'fora-vault-contract'; IsDelegate = $false },
        @{ Dest = 'fora_fork_contract.wasm'; Package = 'fora-fork-contract'; IsDelegate = $false },
        @{ Dest = 'fora_topic_meta_contract.wasm'; Package = 'fora-topic-meta-contract'; IsDelegate = $false },
        @{ Dest = 'fora_file_contract.wasm'; Package = 'fora-file-contract'; IsDelegate = $false },
        @{ Dest = 'fora_attestation_contract.wasm'; Package = 'fora-attestation-contract'; IsDelegate = $false },
        @{ Dest = 'fora_ephemeral_contract.wasm'; Package = 'fora-ephemeral-contract'; IsDelegate = $false },
        @{ Dest = 'fora_canary_contract.wasm'; Package = 'fora-canary-contract'; IsDelegate = $false },
        @{ Dest = 'fora_mod_overlay_contract.wasm'; Package = 'fora-mod-overlay-contract'; IsDelegate = $false },
        @{ Dest = 'fora_media_v2_contract.wasm'; Package = 'fora-media-v2-contract'; IsDelegate = $false },
        @{ Dest = 'fora_imageboard_contract.wasm'; Package = 'fora-imageboard-contract'; IsDelegate = $false },
        @{ Dest = 'fora_pow_signal_contract.wasm'; Package = 'fora-pow-signal-contract'; IsDelegate = $false },
        @{ Dest = 'fora_pow_signal_argon2_contract.wasm'; Package = 'fora-pow-signal-argon2-contract'; IsDelegate = $false },
        @{ Dest = 'fora_media_page_contract.wasm'; Package = 'fora-media-page-contract'; IsDelegate = $false }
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
# for self-contained first-run bootstrap, and host the 13 contract WASMs +
# web.contract.wasm in a dedicated IMMUTABLE burn-key Freenet web-container so
# UI-only updates stay ~1.1 MiB smaller AND no rolling key can ever tamper with
# the contract binaries (giving 1-click user mirrors true zero-dependency on the
# maintainer's keys).
# Shared helper scriptblock for packing, signing, and publishing an immutable container
# safely inside parallel Start-ThreadJob workers.
$publishImmutableScript = {
    param(
        [string]$WorkDir,
        [string]$StageDir,
        [string]$ContractWasmPath,
        [string]$WebContainerToolPath,
        [string]$FdevPath,
        [string]$PublishOnlyScriptPath,
        [int[]]$ExtraApiPortsList,
        [int]$CompressionLevel
    )
    $ErrorActionPreference = 'Stop'
    try {
        $codePath = Join-Path $WorkDir 'web.contract.wasm'
        $keyPath = Join-Path $WorkDir 'web-container-keys.toml'
        $paramsPath = Join-Path $WorkDir 'webapp.parameters'
        $metaPath = Join-Path $WorkDir 'webapp.metadata'
        $archivePath = Join-Path $WorkDir 'webapp.bootstrap.tar.xz'
        $statePath = Join-Path $WorkDir 'webapp.state'

        Copy-Item $ContractWasmPath $codePath -Force
        $items = Get-ChildItem $StageDir -Force | Select-Object -ExpandProperty Name
        if (-not $items) { throw "The source directory $StageDir is empty." }
        $tarVer = (& tar --version 2>$null) -join ' '
        if ($tarVer -match 'bsdtar') {
            & tar -cJf $archivePath --options "xz:compression-level=$CompressionLevel,xz:threads=0" -C $StageDir @items
        } else {
            $prevXz = $env:XZ_OPT
            $env:XZ_OPT = "-$CompressionLevel -T0"
            try { & tar -cJf $archivePath -C $StageDir @items } finally { $env:XZ_OPT = $prevXz }
        }
        if ($LASTEXITCODE -ne 0) { throw "tar failed for $archivePath." }

        & $WebContainerToolPath generate --output $keyPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool generate failed." }
        & $WebContainerToolPath sign --key-file $keyPath --input $archivePath --output $metaPath --parameters $paramsPath --version 1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed." }

        $metaBytes = [IO.File]::ReadAllBytes($metaPath)
        $archBytes = [IO.File]::ReadAllBytes($archivePath)
        $ms = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter($ms)
        try {
            $ml = [BitConverter]::GetBytes([uint64]$metaBytes.Length)
            [Array]::Reverse($ml)
            $bw.Write($ml)
            $bw.Write($metaBytes)
            $al = [BitConverter]::GetBytes([uint64]$archBytes.Length)
            [Array]::Reverse($al)
            $bw.Write($al)
            $bw.Write($archBytes)
            [IO.File]::WriteAllBytes($statePath, $ms.ToArray())
        } finally {
            $bw.Dispose()
            $ms.Dispose()
        }

        $cid = (& $FdevPath get-contract-id --code $codePath --parameters $paramsPath).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $cid) { throw "fdev get-contract-id failed." }
        $stateBytes = (Get-Item $statePath).Length

        & $PublishOnlyScriptPath -StateDir $WorkDir -Fdev $FdevPath | Out-Null
        foreach ($apiPort in $ExtraApiPortsList) {
            if ($apiPort -le 0) { continue }
            & $PublishOnlyScriptPath -StateDir $WorkDir -Fdev $FdevPath -ApiPort $apiPort | Out-Null
        }

        [pscustomobject]@{
            contract_id = $cid
            state_bytes = $stateBytes
        }
    } finally {
        Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Publish the 20 non-delegate contract WASMs split across two compact immutable containers
# (Core: 9 contracts + web.contract.wasm; Extensions: 11 extension contracts), running any
# uncached subset builds/publishes in parallel.
$delegateWasmNames = @('fora_delegate.wasm', 'fora_dm_delegate.wasm')
$extContractWasmNames = @(
    'fora_blob.wasm',
    'fora_dm_contract.wasm',
    'fora_dm_inbox_contract.wasm',
    'fora_vault_contract.wasm',
    'fora_fork_contract.wasm',
    'fora_topic_meta_contract.wasm',
    'fora_file_contract.wasm',
    'fora_attestation_contract.wasm',
    'fora_ephemeral_contract.wasm',
    'fora_canary_contract.wasm',
    'fora_mod_overlay_contract.wasm',
    'fora_media_v2_contract.wasm',
    'fora_imageboard_contract.wasm',
    'fora_pow_signal_contract.wasm',
    'fora_pow_signal_argon2_contract.wasm',
    'fora_media_page_contract.wasm'
)
$contractsContractId = ''
$contractsExtContractId = ''
$webContractSha256 = (Get-FileHash -Path $contractWasm -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not $InlineAllContracts) {
    if ($ImmutableRelease) {
        $ContractsStateDir = Join-Path $immutableWorkDir 'contracts-container'
    } elseif (-not $ContractsStateDir) {
        $ContractsStateDir = Join-Path $StateDir 'contracts-container'
    }
    New-Item -ItemType Directory -Force $ContractsStateDir | Out-Null

    $repoContractsDir = Join-Path $repoRoot 'ui\public\contracts'
    $allNonDelegateWasms = Get-ChildItem $repoContractsDir -File -Filter '*.wasm' |
        Where-Object { $delegateWasmNames -notcontains $_.Name } |
        Sort-Object Name
    if (-not $allNonDelegateWasms) {
        throw "No non-delegate contract WASMs found in $repoContractsDir."
    }
    $coreWasms = @($allNonDelegateWasms | Where-Object { $extContractWasmNames -notcontains $_.Name })
    $extWasms = @($allNonDelegateWasms | Where-Object { $extContractWasmNames -contains $_.Name })

    $contractSubsets = @(
        [pscustomobject]@{
            Role               = 'core'
            Title              = 'Fora Core Contracts (Immutable)'
            Wasms              = $coreWasms
            IncludeWebContract = $true
            ManifestPath       = Join-Path $ContractsStateDir 'immutable-core-manifest.json'
        },
        [pscustomobject]@{
            Role               = 'ext'
            Title              = 'Fora Extension Contracts (Immutable)'
            Wasms              = $extWasms
            IncludeWebContract = $false
            ManifestPath       = Join-Path $ContractsStateDir 'immutable-ext-manifest.json'
        }
    )

    $publishOnlyPath = Join-Path $repoRoot 'publish-only.ps1'
    $subsetJobs = @()
    foreach ($subset in $contractSubsets) {
        $fpLines = @()
        foreach ($wasmFile in $subset.Wasms) {
            $h = (Get-FileHash -Path $wasmFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $fpLines += "$h  $($wasmFile.Name)"
        }
        if ($subset.IncludeWebContract) {
            $fpLines += "$webContractSha256  web.contract.wasm"
        }
        $fp = ($fpLines -join "`n")

        $cachedId = ''
        if (-not $ImmutableRelease -and -not $PublishContractsContainer -and (Test-Path $subset.ManifestPath)) {
            try {
                $cached = Get-Content $subset.ManifestPath -Raw | ConvertFrom-Json
                if ($cached.fingerprint -eq $fp -and $cached.contract_id) {
                    $cachedId = [string]$cached.contract_id
                }
            } catch {
                Write-Warning "Failed to read cached $($subset.Role) contracts manifest; republishing."
            }
        }

        if ($cachedId) {
            if ($subset.Role -eq 'core') { $contractsContractId = $cachedId } else { $contractsExtContractId = $cachedId }
            Write-Host "Reusing up-to-date IMMUTABLE $($subset.Role) contracts web-container: $cachedId"
        } else {
            $workDir = Join-Path $tempDir ("fora-contracts-$($subset.Role)-" + [Guid]::NewGuid().ToString('N'))
            $stageDir = Join-Path $workDir 'stage'
            $stageContractsDir = Join-Path $stageDir 'contracts'
            New-Item -ItemType Directory -Force $stageContractsDir | Out-Null
            Set-Content -Path (Join-Path $stageDir 'index.html') -Value "<!doctype html><meta charset=`"utf-8`"><title>$($subset.Title)</title>" -NoNewline -Encoding utf8
            Set-Content -Path (Join-Path $stageDir 'version.txt') -Value '1' -NoNewline -Encoding ascii
            foreach ($wasmFile in $subset.Wasms) {
                Copy-Item $wasmFile.FullName (Join-Path $stageContractsDir $wasmFile.Name) -Force
            }
            if ($subset.IncludeWebContract) {
                Copy-Item $contractWasm (Join-Path $stageContractsDir 'web.contract.wasm') -Force
            }
            $cLevel = if ($Production) { 9 } else { 6 }
            Write-Host "Packing & publishing IMMUTABLE $($subset.Role) contracts container ($($subset.Wasms.Count) WASMs, xz -$cLevel)..."
            $job = Start-ThreadJob -ScriptBlock $publishImmutableScript -ArgumentList @(
                $workDir, $stageDir, $contractWasm, $webContainerTool, $fdev, $publishOnlyPath, $ExtraApiPorts, $cLevel
            )
            $subsetJobs += [pscustomobject]@{
                Subset      = $subset
                Fingerprint = $fp
                Job         = $job
            }
        }
    }

    foreach ($entry in $subsetJobs) {
        $res = Receive-Job -Job $entry.Job -Wait -AutoRemoveJob
        if (-not $res -or -not $res.contract_id) {
            throw "Failed publishing immutable $($entry.Subset.Role) contracts container."
        }
        $cidOut = [string]$res.contract_id
        if ($entry.Subset.Role -eq 'core') { $contractsContractId = $cidOut } else { $contractsExtContractId = $cidOut }
        Write-Host ("Published IMMUTABLE {0} contracts container ({1:n2} MiB) to {2} (signing key destroyed)." -f $entry.Subset.Role, ($res.state_bytes / 1MB), $cidOut)
        if (-not $ImmutableRelease) {
            [pscustomobject]@{
                schema              = 'fora-immutable-contracts-v1'
                role                = $entry.Subset.Role
                contract_id         = $cidOut
                web_contract_sha256 = $webContractSha256
                fingerprint         = $entry.Fingerprint
            } | ConvertTo-Json -Depth 4 | Set-Content -Path $entry.Subset.ManifestPath -Encoding utf8
        }
    }

    $env:CONTRACTS_WEB_CONTAINER_ID = $contractsContractId
    $env:CONTRACTS_EXT_WEB_CONTAINER_ID = $contractsExtContractId
} else {
    $env:CONTRACTS_WEB_CONTAINER_ID = ''
    $env:CONTRACTS_EXT_WEB_CONTAINER_ID = ''
}

if (-not $SkipBuild) {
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
} else {
    Write-Host "Skipping UI build (-SkipBuild); reusing existing $buildProfile bundle in $TargetDir."
}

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
# ones index.html (and the compiled WASM) do not load: the archive would
# otherwise carry dozens of multi-megabyte wasm and stale css files.
$assetsDir = Join-Path $publicDir.FullName 'assets'
$indexHtml = Get-Content (Join-Path $publicDir.FullName 'index.html') -Raw
$currentJs = [regex]::Match($indexHtml, 'assets/(fora-ui-[A-Za-z0-9]+\.js)').Groups[1].Value
$currentCss = [regex]::Match($indexHtml, 'assets/(styles-[A-Za-z0-9]+\.css)').Groups[1].Value
$currentWasm = ''
if ($currentJs) {
    $currentJsPath = Join-Path $assetsDir $currentJs
    $jsText = Get-Content $currentJsPath -Raw
    $currentWasm = [regex]::Match($jsText, 'fora-ui_bg-[A-Za-z0-9]+\.wasm').Value
    # Dioxus 0.7 loads asset!("/assets/styles.css") from WASM rather than index.html,
    # so extract the active hashed stylesheet name from the current WASM when absent in HTML.
    if (-not $currentCss -and $currentWasm) {
        $currentWasmPath = Join-Path $assetsDir $currentWasm
        if (Test-Path $currentWasmPath) {
            $wasmAscii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($currentWasmPath))
            $cssMatch = [regex]::Match($wasmAscii, 'styles-dxh[a-f0-9]+\.css')
            if ($cssMatch.Success) { $currentCss = $cssMatch.Value }
        }
    }
    $stale = Get-ChildItem $assetsDir -File | Where-Object {
        ($_.Name -like 'fora-ui-*.js' -and $_.Name -ne $currentJs) -or
        ($currentWasm -and $_.Name -like 'fora-ui_bg-*.wasm' -and $_.Name -ne $currentWasm) -or
        ($_.Name -like 'styles-*.css' -and $_.Name -ne $currentCss) -or
        ($_.Name -like 'fora_logo-*.svg')
    }
    if ($stale) {
        $freed = ($stale | Measure-Object Length -Sum).Sum
        $stale | Remove-Item -Force
        Write-Host ("Removed {0} stale bundle files ({1:n2} MiB)." -f $stale.Count, ($freed / 1MB))
    }
}

# Ensure container-relative static assets (styles.css & fora_logo.svg) are always
# fresh at the web-container root so cloned mirrors load them from their own ID.
Copy-Item (Join-Path $repoRoot 'ui\assets\styles.css') (Join-Path $publicDir.FullName 'styles.css') -Force
Copy-Item (Join-Path $repoRoot 'ui\assets\fora_logo.svg') (Join-Path $publicDir.FullName 'fora_logo.svg') -Force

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

# Stage the final UI archive in a temporary directory so $publicDir remains
# intact for incremental checks or switching between chunked and inline modes.
$uiArchiveSourceDir = $publicDir.FullName
$uiStageDir = $null
$uiWasmSha256 = ''
if ($currentWasm -and (Test-Path (Join-Path $assetsDir $currentWasm))) {
    $uiWasmSha256 = (Get-FileHash -Path (Join-Path $assetsDir $currentWasm) -Algorithm SHA256).Hash.ToLowerInvariant()
}
if (-not $InlineUiWasm -and $UiWasmChunkCount -gt 1 -and $currentJs -and $currentWasm) {
    $currentWasmPath = Join-Path $assetsDir $currentWasm
    if (-not (Test-Path $currentWasmPath)) {
        throw "Expected UI WASM at $currentWasmPath but it was not found."
    }

    $wasmBytes = [IO.File]::ReadAllBytes($currentWasmPath)
    $wasmTotalBytes = $wasmBytes.Length
    $wasmSha256 = $uiWasmSha256
    $chunksCacheDir = if ($ImmutableRelease) { Join-Path $immutableWorkDir 'ui-wasm-chunks' } else { Join-Path $StateDir 'ui-wasm-chunks' }
    $chunksManifestPath = Join-Path $chunksCacheDir 'manifest.json'
    New-Item -ItemType Directory -Force $chunksCacheDir | Out-Null

    $chunkMetaList = $null
    if (-not $ImmutableRelease -and -not $PublishUiChunks -and (Test-Path $chunksManifestPath)) {
        try {
            $cached = Get-Content $chunksManifestPath -Raw | ConvertFrom-Json
            if ($cached.wasm_sha256 -eq $wasmSha256 -and
                [int]$cached.wasm_size -eq $wasmTotalBytes -and
                $cached.chunks.Count -eq $UiWasmChunkCount) {
                $chunkMetaList = @($cached.chunks)
                Write-Host ("Reusing {0} cached immutable UI WASM chunks for sha256={1}..." -f $UiWasmChunkCount, $wasmSha256.Substring(0, 12))
            }
        } catch {
            Write-Warning "Failed to read cached UI WASM chunk manifest; republishing chunks."
        }
    }

    if (-not $chunkMetaList) {
        $chunkMetaList = New-Object object[] $UiWasmChunkCount
        $chunkSize = [int][Math]::Ceiling($wasmTotalBytes / $UiWasmChunkCount)
        $chunkCompressionLevel = if ($Production) { 9 } else { 6 }
        $publishOnlyPath = Join-Path $repoRoot 'publish-only.ps1'
        Write-Host ("Splitting {0} ({1:n2} MiB raw) into {2} immutable Freenet web-containers in parallel (xz -{3})..." -f $currentWasm, ($wasmTotalBytes / 1MB), $UiWasmChunkCount, $chunkCompressionLevel)
        $chunkJobs = @()
        for ($i = 0; $i -lt $UiWasmChunkCount; $i++) {
            $offset = $i * $chunkSize
            $len = [Math]::Min($chunkSize, $wasmTotalBytes - $offset)
            $slice = New-Object byte[] $len
            [Array]::Copy($wasmBytes, $offset, $slice, 0, $len)

            $chunkWorkDir = Join-Path $tempDir ("fora-ui-chunk-$i-" + [Guid]::NewGuid().ToString('N'))
            $chunkContentDir = Join-Path $chunkWorkDir 'content'
            New-Item -ItemType Directory -Force $chunkContentDir | Out-Null
            $partPath = Join-Path $chunkContentDir 'part.bin'
            [IO.File]::WriteAllBytes($partPath, $slice)
            $chunkSha256 = (Get-FileHash -Path $partPath -Algorithm SHA256).Hash.ToLowerInvariant()
            Set-Content -Path (Join-Path $chunkContentDir 'index.html') -Value "<!doctype html><meta charset=`"utf-8`"><title>Fora UI Chunk $i</title>" -NoNewline -Encoding utf8

            $job = Start-ThreadJob -ScriptBlock $publishImmutableScript -ArgumentList @(
                $chunkWorkDir, $chunkContentDir, $contractWasm, $webContainerTool, $fdev, $publishOnlyPath, $ExtraApiPorts, $chunkCompressionLevel
            )
            $chunkJobs += [pscustomobject]@{
                Index  = $i
                Size   = $len
                Sha256 = $chunkSha256
                Job    = $job
            }
        }

        foreach ($cj in $chunkJobs) {
            $res = Receive-Job -Job $cj.Job -Wait -AutoRemoveJob
            if (-not $res -or -not $res.contract_id) {
                throw "Failed publishing UI chunk $($cj.Index)."
            }
            $cidOut = [string]$res.contract_id
            Write-Host ("  Published UI chunk {0}/{1} ({2:n2} MiB xz-{3}) to {4}" -f ($cj.Index + 1), $UiWasmChunkCount, ($res.state_bytes / 1MB), $chunkCompressionLevel, $cidOut)
            $chunkMetaList[$cj.Index] = [pscustomobject]@{
                id     = $cidOut
                size   = $cj.Size
                sha256 = $cj.Sha256
            }
        }

        $manifestObj = [pscustomobject]@{
            wasm_sha256 = $wasmSha256
            wasm_size   = $wasmTotalBytes
            chunks      = $chunkMetaList
        }
        $manifestObj | ConvertTo-Json -Depth 4 | Set-Content -Path $chunksManifestPath -Encoding utf8
    }

    # Copy $publicDir to a staging dir, remove the monolithic UI WASM, and patch
    # the bootstrap JS to fetch (up to 3 concurrent) + verify + instantiate the chunked WASM.
    $uiStageDir = Join-Path $tempDir ("fora-ui-stage-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $uiStageDir | Out-Null
    Copy-Item -Path (Join-Path $publicDir.FullName '*') -Destination $uiStageDir -Recurse -Force
    Remove-Item (Join-Path $uiStageDir "assets\$currentWasm") -Force

    $stagedJsPath = Join-Path $uiStageDir "assets\$currentJs"
    $stagedJs = Get-Content $stagedJsPath -Raw
    $targetPattern = '\{module_or_path:"[^"]*fora-ui_bg-[A-Za-z0-9]+\.wasm"\}'
    $matchCount = ([regex]::Matches($stagedJs, $targetPattern)).Count
    if ($matchCount -ne 1) {
        throw "Expected exactly 1 module_or_path match in $currentJs, found $matchCount."
    }

    $chunksJson = ConvertTo-Json -InputObject @($chunkMetaList) -Compress
    $loaderJs = @'
async function __foraLoadChunkedWasm(chunks,totalBytes,expectedSha256){const m=location.pathname.match(/^(.*\/contract\/web\/)/),prefix=m?m[1]:"/v1/contract/web/",root=document.getElementById("main"),setStatus=(msg,err)=>{if(!root||(root.firstElementChild&&root.firstElementChild.id!=="__fora_chunk_loader"))return;root.innerHTML='<div id="__fora_chunk_loader" style="min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,sans-serif;padding:24px;text-align:center;color:'+(err?"#ef4444":"#64748b")+'"><div><div style="font-size:15px;font-weight:500">'+msg+"</div>"+(err?'<button onclick="location.reload()" style="margin-top:12px;padding:6px 14px;border-radius:6px;border:1px solid currentColor;background:transparent;color:inherit;cursor:pointer">Retry</button>':"")+"</div></div>"},sha256Hex=async buf=>{if(!(globalThis.crypto&&crypto.subtle&&typeof crypto.subtle.digest==="function"))return null;const d=new Uint8Array(await crypto.subtle.digest("SHA-256",buf));let h="";for(let j=0;j<d.length;j++)h+=d[j].toString(16).padStart(2,"0");return h},out=new Uint8Array(totalBytes),offsets=new Array(chunks.length);let curOff=0;for(let i=0;i<chunks.length;i++){offsets[i]=curOff;curOff+=chunks[i].size}if(curOff!==totalBytes){throw new Error("Invalid chunk manifest size")}let done=0,nextIdx=0;setStatus("Loading Fora (0/"+chunks.length+")...");const worker=async()=>{while(true){const i=nextIdx++;if(i>=chunks.length)return;const c=chunks[i],url=prefix+c.id+"/part.bin";let part=null;for(let attempt=1;attempt<=6;attempt++){try{const res=await fetch(url,{cache:attempt===1?"force-cache":"no-store"});if(!res.ok)throw new Error("HTTP "+res.status);const buf=new Uint8Array(await res.arrayBuffer());if(buf.byteLength!==c.size)throw new Error("size "+buf.byteLength+" != "+c.size);const h=await sha256Hex(buf);if(h&&c.sha256&&h!==c.sha256)throw new Error("chunk hash mismatch");part=buf;break}catch(e){if(attempt===6){setStatus("Failed to load Fora chunk "+(i+1)+"/"+chunks.length+" ("+(e&&e.message?e.message:e)+").",!0);throw e}setStatus("Loading Fora ("+done+"/"+chunks.length+") - retry chunk "+(i+1)+"...");await new Promise(r=>setTimeout(r,Math.min(2000*attempt,10000)))}}out.set(part,offsets[i]);done++;setStatus("Loading Fora ("+done+"/"+chunks.length+")...")}};await Promise.all(Array.from({length:Math.min(3,chunks.length)},worker));if(out[0]!==0||out[1]!==97||out[2]!==115||out[3]!==109){setStatus("Invalid Fora WASM payload.",!0);throw new Error("Invalid reassembled WASM")}const fullHex=await sha256Hex(out);if(fullHex&&expectedSha256&&fullHex!==expectedSha256){setStatus("Fora WASM integrity check failed.",!0);throw new Error("SHA-256 mismatch")}const el=document.getElementById("__fora_chunk_loader");if(el)el.remove();return out}
'@.Trim()
    $replacement = "{module_or_path:__foraLoadChunkedWasm($chunksJson,$wasmTotalBytes,`"$wasmSha256`")}"
    $patchedJs = ([regex]::Replace($stagedJs, $targetPattern, { param($m) $replacement }, 1)) + "`n" + $loaderJs + "`n"
    [IO.File]::WriteAllText($stagedJsPath, $patchedJs, [Text.UTF8Encoding]::new($false))
    $uiArchiveSourceDir = $uiStageDir
    Write-Host ("Chunked UI mode: omitted {0} ({1:n2} MiB raw) from main container; split across {2} chunks." -f $currentWasm, ($wasmTotalBytes / 1MB), $UiWasmChunkCount)
}

# Build immutable pre-compressed XZ Block 1 (`mirror-base`) + `mirror-manifest.json`
# via `wasm-tool build-mirror-base` (pure Rust + static liblzma; zero Python dependency)
# so any user can publish an independent forum site or mirror in 1 click directly
# from the browser without needing a WASM LZMA encoder or maintainer keys.
if ($contractsContractId) {
    if (-not $uiStageDir) {
        $uiStageDir = Join-Path $tempDir ("fora-ui-stage-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force $uiStageDir | Out-Null
        Copy-Item -Path (Join-Path $publicDir.FullName '*') -Destination $uiStageDir -Recurse -Force
        $uiArchiveSourceDir = $uiStageDir
    }
    $mirrorBuildDir = Join-Path $tempDir ("fora-mirror-base-build-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $mirrorBuildDir | Out-Null
    try {
        $block1Path = Join-Path $mirrorBuildDir 'block1.bin'
        $metaJsonPath = Join-Path $mirrorBuildDir 'meta.json'
        $wasmToolManifest = Join-Path $repoRoot 'tools\wasm-tool\Cargo.toml'
        & cargo run --locked --release --manifest-path $wasmToolManifest -- build-mirror-base --source-dir $uiArchiveSourceDir --out-block $block1Path --out-meta $metaJsonPath --level 9
        if ($LASTEXITCODE -ne 0) { throw "wasm-tool build-mirror-base failed." }
        $mirrorMeta = Get-Content $metaJsonPath -Raw | ConvertFrom-Json

        $mirrorCacheDir = if ($ImmutableRelease) { Join-Path $immutableWorkDir 'mirror-base-cache' } else { Join-Path $StateDir 'mirror-base-cache' }
        $mirrorCachePath = Join-Path $mirrorCacheDir 'manifest.json'
        New-Item -ItemType Directory -Force $mirrorCacheDir | Out-Null

        $mirrorBaseContractId = ''
        if (-not $ImmutableRelease -and -not $PublishUiChunks -and (Test-Path $mirrorCachePath)) {
            try {
                $cachedMirror = Get-Content $mirrorCachePath -Raw | ConvertFrom-Json
                if ($cachedMirror.block1_sha256 -eq $mirrorMeta.block1_sha256 -and $cachedMirror.contract_id) {
                    $mirrorBaseContractId = [string]$cachedMirror.contract_id
                    Write-Host ("Reusing cached immutable mirror-base container: {0} (sha256={1}...)" -f $mirrorBaseContractId, $mirrorMeta.block1_sha256.Substring(0, 12))
                }
            } catch {
                Write-Warning "Failed to read cached mirror-base manifest; republishing."
            }
        }

        if (-not $mirrorBaseContractId) {
            $mbWorkDir = Join-Path $tempDir ("fora-mirror-base-pub-" + [Guid]::NewGuid().ToString('N'))
            $mbContentDir = Join-Path $mbWorkDir 'content'
            New-Item -ItemType Directory -Force $mbContentDir | Out-Null
            try {
                Copy-Item $block1Path (Join-Path $mbContentDir 'block1.bin') -Force
                Set-Content -Path (Join-Path $mbContentDir 'index.html') -Value '<!doctype html><meta charset="utf-8"><title>Fora Mirror Base</title>' -NoNewline -Encoding utf8

                $mbCode = Join-Path $mbWorkDir 'web.contract.wasm'
                $mbKey = Join-Path $mbWorkDir 'web-container-keys.toml'
                $mbParams = Join-Path $mbWorkDir 'webapp.parameters'
                $mbMeta = Join-Path $mbWorkDir 'webapp.metadata'
                $mbArchive = Join-Path $mbWorkDir 'webapp.bootstrap.tar.xz'
                $mbState = Join-Path $mbWorkDir 'webapp.state'

                Copy-Item $contractWasm $mbCode -Force
                # block1.bin is already xz-9 compressed, so level 1 wraps it quickly with zero wasted CPU.
                New-TarXzArchive -SourceDir $mbContentDir -ArchivePath $mbArchive -CompressionLevel 1

                & $webContainerTool generate --output $mbKey
                if ($LASTEXITCODE -ne 0) { throw "web-container-tool generate failed for mirror-base." }
                & $webContainerTool sign --key-file $mbKey --input $mbArchive --output $mbMeta --parameters $mbParams --version 1
                if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed for mirror-base." }

                Write-WebContainerState -MetadataPath $mbMeta -ArchivePath $mbArchive -StatePath $mbState
                $mirrorBaseContractId = (& $fdev get-contract-id --code $mbCode --parameters $mbParams).Trim()
                if ($LASTEXITCODE -ne 0 -or -not $mirrorBaseContractId) {
                    throw "fdev get-contract-id failed for mirror-base."
                }
                $mbStateBytes = (Get-Item $mbState).Length
                Write-Host ("Publishing IMMUTABLE mirror-base container ({0:n2} MiB) to {1}..." -f ($mbStateBytes / 1MB), $mirrorBaseContractId)
                & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $mbWorkDir -Fdev $fdev
                foreach ($apiPort in $ExtraApiPorts) {
                    if ($apiPort -le 0) { continue }
                    Write-Host "Publishing immutable mirror-base container to API port $apiPort..."
                    & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $mbWorkDir -Fdev $fdev -ApiPort $apiPort
                }

                if (-not $ImmutableRelease) {
                    [pscustomobject]@{
                        block1_sha256 = $mirrorMeta.block1_sha256
                        contract_id   = $mirrorBaseContractId
                    } | ConvertTo-Json -Depth 4 | Set-Content -Path $mirrorCachePath -Encoding utf8
                }
            } finally {
                Remove-Item $mbWorkDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        $stagedIndexHtml = Get-Content (Join-Path $uiArchiveSourceDir 'index.html') -Raw
        $indexTemplate = $stagedIndexHtml.Replace("/v1/contract/web/$contractId/", "/v1/contract/web/{{CONTRACT_ID}}/").Replace("<title>Fora</title>", "<title>{{SITE_TITLE}}</title>")
        $mirrorManifestObj = [ordered]@{
            schema                     = 'fora-mirror-manifest-v1'
            source_ui_version          = "$chosenVersion"
            contracts_container_id     = $contractsContractId
            contracts_ext_container_id = $contractsExtContractId
            web_contract_path          = 'contracts/web.contract.wasm'
            web_contract_sha256      = $webContractSha256
            mirror_base_id           = $mirrorBaseContractId
            mirror_base_path         = 'block1.bin'
            mirror_base_sha256       = [string]$mirrorMeta.block1_sha256
            block1_unpadded_size     = [uint64]$mirrorMeta.block1_unpadded_size
            block1_uncompressed_size = [uint64]$mirrorMeta.block1_uncompressed_size
            index_html_template      = $indexTemplate
        }
        $mirrorManifestJson = $mirrorManifestObj | ConvertTo-Json -Depth 4 -Compress
        [IO.File]::WriteAllText((Join-Path $uiArchiveSourceDir 'mirror-manifest.json'), $mirrorManifestJson, [Text.UTF8Encoding]::new($false))
        Write-Host ("Wrote mirror-manifest.json (contracts={0}, mirror_base={1})." -f $contractsContractId, $mirrorBaseContractId)
    } finally {
        Remove-Item $mirrorBuildDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Build the tar.xz exactly like deploy-tool: entries relative to public, no ./.
# Use level 9 for production or chunked shell (tiny ~0.55 MiB shell compresses in <2s);
# inline local dev deploys keep fast multi-threaded xz (level 1, all cores).
$compressionLevel = if ($Production -or $uiStageDir) { 9 } else { 1 }
try {
    New-TarXzArchive -SourceDir $uiArchiveSourceDir -ArchivePath $archive -CompressionLevel $compressionLevel
} finally {
    if ($uiStageDir) {
        Remove-Item $uiStageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$mainArchiveSize = (Get-Item $archive).Length
Write-Host ("Main UI archive: {0:n2} MiB (xz -{1})" -f ($mainArchiveSize / 1MB), $compressionLevel)

Write-Host "Signing web container..."
if ($ImmutableRelease) {
    & $webContainerTool sign --key-file $immutableKeyFile --input $archive --output $metadata --parameters $parameters --version $chosenVersion
    if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed for immutable release." }
    $verifiedId = (& $fdev get-contract-id --code $contractWasm --parameters $parameters).Trim()
    if ($verifiedId -ne $contractId) {
        throw "Immutable contract ID mismatch: expected $contractId, got $verifiedId."
    }
} else {
    $env:PROJECT_ID = $projectId
    & $webContainerTool sign --input $archive --output $metadata --parameters $parameters --version $chosenVersion
    if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed." }
}

Write-WebContainerState -MetadataPath $metadata -ArchivePath $archive -StatePath $state

$publishDir = if ($ImmutableRelease) { $immutableWorkDir } else { $StateDir }
if (-not $ImmutableRelease) {
    # Match deploy-tool: reserve the version even if the publish below fails.
    Set-Content -Path $versionFile -Value ($chosenVersion + 1)
}

Write-Host "Publishing..."
& (Join-Path $repoRoot 'publish-only.ps1') -StateDir $publishDir -Fdev $fdev

foreach ($apiPort in $ExtraApiPorts) {
    if ($apiPort -le 0) { continue }
    Write-Host "Publishing to API port $apiPort..."
    & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $publishDir -Fdev $fdev -ApiPort $apiPort
}

if ($ImmutableRelease) {
    Write-Host ""
    Write-Host "=== IMMUTABLE RELEASE PUBLISHED (EPHEMERAL PRIVATE KEYS WILL NOW BE DESTROYED) ==="
    Write-Host "  Contract ID:    $contractId"
    Write-Host "  Open URL:       https://freenet.org/open/#$contractId/"
    Write-Host "  Local Node URL: http://127.0.0.1:7509/v1/contract/web/$contractId/"
    Write-Host "  Gateway URL:    https://web.freenet.org/v1/contract/web/$contractId/"
    if ($contractsContractId) {
        Write-Host "  Contracts ID:   $contractsContractId (immutable burn-key)"
    } else {
        Write-Host "  Contracts ID:   inline (all 15 WASMs bundled)"
    }
    if ($uiWasmSha256) {
        Write-Host "  UI WASM SHA256: $uiWasmSha256"
    }
    Write-Host "  Version:        $chosenVersion (rolling StateDir untouched)"
    Write-Host "================================================================================="
} else {
    Write-Host "Deployed version $chosenVersion."
}
} finally {
    if ($immutableWorkDir -and (Test-Path $immutableWorkDir)) {
        Remove-Item $immutableWorkDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Destroyed ephemeral immutable release keys & staging directory."
    }
    if ($null -eq $prevCargoTargetDir) { Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue } else { $env:CARGO_TARGET_DIR = $prevCargoTargetDir }
    if ($null -eq $prevWebContainerVersion) { Remove-Item Env:WEB_CONTAINER_VERSION -ErrorAction SilentlyContinue } else { $env:WEB_CONTAINER_VERSION = $prevWebContainerVersion }
    if ($null -eq $prevContractsWebContainerId) { Remove-Item Env:CONTRACTS_WEB_CONTAINER_ID -ErrorAction SilentlyContinue } else { $env:CONTRACTS_WEB_CONTAINER_ID = $prevContractsWebContainerId }
    if ($null -eq $prevRustcWrapper) { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue } else { $env:RUSTC_WRAPPER = $prevRustcWrapper }
    if ($null -eq $prevProjectId) { Remove-Item Env:PROJECT_ID -ErrorAction SilentlyContinue } else { $env:PROJECT_ID = $prevProjectId }
    if ($null -eq $prevSourceDateEpoch) { Remove-Item Env:SOURCE_DATE_EPOCH -ErrorAction SilentlyContinue } else { $env:SOURCE_DATE_EPOCH = $prevSourceDateEpoch }
    if ($null -eq $prevReproducibleBuild) { Remove-Item Env:REPRODUCIBLE_BUILD -ErrorAction SilentlyContinue } else { $env:REPRODUCIBLE_BUILD = $prevReproducibleBuild }
    if ($null -eq $prevCargoEncodedRustflags) { Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue } else { $env:CARGO_ENCODED_RUSTFLAGS = $prevCargoEncodedRustflags }
}
