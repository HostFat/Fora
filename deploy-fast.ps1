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
    # Rebuild and overwrite bundled delegate wasm (`plaza_delegate.wasm` and
    # `plaza_dm_delegate.wasm`). Off by default because delegates are keyed by
    # their exact wasm bytes (use `wasm-tool sync` for official delegate builds
    # and register old keys in `legacy_delegates.toml` / `legacy_dm_delegates.toml`).
    [switch]$RebuildDelegates,
    # Additional WebSocket API ports to publish the signed bundle to, for
    # example a tunnel to the Oracle node (7511). The default node is always
    # published first.
    [int[]]$ExtraApiPorts = @(),
    [string]$StateDir = (Join-Path $env:APPDATA 'freetalk'),
    [string]$TargetDir = (Join-Path $PSScriptRoot 'target\dx-fast')
)

$ErrorActionPreference = 'Stop'
$repoRoot = $PSScriptRoot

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

# PowerShell can treat an extensionless binary as a document. Copy it to a
# .exe so the call is a native executable.
function Ensure-Exe {
    param([string]$Path, [string]$Name)
    if (-not $Path) { return $Path }
    if ($Path -match '\.exe$') { return $Path }
    $copy = Join-Path $env:TEMP "$Name-fast-deploy.exe"
    Copy-Item $Path $copy -Force
    return $copy
}

# dx and fdev live outside PATH on this machine.
$dx = Find-Tool -Name 'dx' -Candidates @(
    (Join-Path $env:USERPROFILE 'code\freenet\bin\dx'),
    (Join-Path $env:USERPROFILE '.cargo\bin\dx.exe')
)
$fdev = Find-Tool -Name 'fdev' -Candidates @(
    (Join-Path $env:LOCALAPPDATA 'freenet\bin\fdev.exe'),
    (Join-Path $env:USERPROFILE '.cargo\bin\fdev.exe'),
    (Join-Path $env:USERPROFILE 'code\freenet\bin\fdev')
)
$webContainerTool = Find-Tool -Name 'web-container-tool' -Candidates @(
    (Join-Path $env:TEMP 'web-container-tool.exe'),
    (Join-Path $repoRoot '..\freenet-shared\target\release\web-container-tool.exe'),
    (Join-Path $repoRoot '..\freenet-shared\web-container-tool\target\release\web-container-tool.exe'),
    (Join-Path $repoRoot '..\freenet-shared\web-container-tool\target\debug\web-container-tool.exe')
)
$npm = Find-Tool -Name 'npm' -Candidates @(
    (Join-Path $env:ProgramFiles 'nodejs\npm.cmd'),
    (Join-Path $env:USERPROFILE 'AppData\Roaming\npm\npm.cmd')
)

if (-not $dx) { throw "dx not found. Install dioxus-cli." }
if (-not $fdev) { throw "fdev not found. Install it or run deploy-tool deploy once." }
if (-not $webContainerTool) {
    throw "web-container-tool not found. Run deploy-tool deploy once (it extracts the tool to %TEMP%), or build it from freenet-shared."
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

$projectId = 'freetalk'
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

$contractId = (& $fdev get-contract-id --code $contractWasm --parameters $parameters).Trim()
if ($LASTEXITCODE -ne 0 -or -not $contractId) {
    throw "fdev get-contract-id failed (exit $LASTEXITCODE) or returned an empty contract id."
}

Write-Host "Deploying version $chosenVersion to $contractId"
Write-Host "  target dir: $TargetDir"

# Skip the whole build and publish when nothing changed since the last bundle.
if ($SkipIfUnchanged) {
    $bundleIndex = Get-ChildItem $TargetDir -Recurse -Directory -Filter 'public' -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName 'index.html') } |
        Sort-Object { (Get-Item (Join-Path $_.FullName 'index.html')).LastWriteTime } -Descending |
        Select-Object -First 1
    if ($bundleIndex) {
        $lastBuild = (Get-Item (Join-Path $bundleIndex.FullName 'index.html')).LastWriteTime
        $inputDirs = @(
            'ui\src', 'ui\assets', 'ui\public', 'common\src',
            'plaza-contract\src', 'plaza-delegate\src',
            'plaza-blob-core\src', 'plaza-blob\src',
            'dm-core\src', 'dm-contract\src', 'dm-inbox-contract\src', 'dm-delegate\src',
            'topic-core\src', 'topic-contract\src',
            'section-contract\src', 'activity-contract\src',
            'moderation-contract\src', 'profile-contract\src',
            'member-contract\src'
        ) |
            ForEach-Object { Join-Path $repoRoot $_ } |
            Where-Object { Test-Path $_ }
        $newestInput = Get-ChildItem $inputDirs -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
        $rootFiles = @(
            'Cargo.toml',
            'Cargo.lock',
            'legacy_delegates.toml',
            'legacy_dm_delegates.toml',
            'ui\build.rs'
        ) |
            ForEach-Object { Join-Path $repoRoot $_ } |
            Where-Object { Test-Path $_ }
        $newestRoot = $rootFiles |
            ForEach-Object { (Get-Item $_).LastWriteTime } |
            Sort-Object -Descending |
            Select-Object -First 1
        if ((-not $newestInput -or $newestInput.LastWriteTime -le $lastBuild) -and
            (-not $newestRoot -or $newestRoot -le $lastBuild)) {
            Write-Host "No source changes since the last bundle; nothing to deploy."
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
$env:CARGO_TARGET_DIR = $TargetDir
$env:WEB_CONTAINER_VERSION = "$chosenVersion"
if (-not $env:RUSTC_WRAPPER -and (Get-Command 'sccache' -ErrorAction SilentlyContinue)) {
    $env:RUSTC_WRAPPER = 'sccache'
}

$buildProfile = if ($Production) { "release" } elseif ($DevBuild) { "wasm-dev" } else { "release-fast" }

# Rebuild the bundled contract/delegate only when their sources or the shared
# common crate changed. The UI embeds these wasm files, so they must match the
# source. They use the same target dir as the UI build, which shares the
# compiled dependencies.
if (-not $SkipContractBuild) {
    # Each artifact watches only the sources that change its own compiled
    # bytes. The delegate store is keyed by its WASM, so rebuilding it for an
    # unrelated `common` change would throw away the board list and the stored
    # signing keys. Watch only the delegate crate and the request/response
    # types it shares.
    $artifactSources = @{
        'plaza_contract.wasm' = @('common\src', 'plaza-contract\src')
        'plaza_delegate.wasm' = @('plaza-delegate\src', 'common\src\chat_delegate.rs')
        'plaza_dm_delegate.wasm' = @('dm-delegate\src', 'dm-core\src')
        'plaza_dm_contract.wasm' = @('dm-contract\src', 'dm-core\src')
        'plaza_dm_inbox_contract.wasm' = @('dm-inbox-contract\src', 'common\src\dm_inbox.rs')
        'plaza_topic_contract.wasm' = @('topic-contract\src', 'topic-core\src', 'common\src')
        'plaza_section_contract.wasm' = @('section-contract\src', 'common\src')
        'plaza_activity_contract.wasm' = @('activity-contract\src', 'common\src')
        'plaza_moderation_contract.wasm' = @('moderation-contract\src', 'common\src')
        'plaza_profile_contract.wasm' = @('profile-contract\src', 'common\src')
        'plaza_member_contract.wasm' = @('member-contract\src', 'common\src')
        'plaza_blob.wasm' = @('plaza-blob-core\src', 'plaza-blob\src')
    }
    $wasmArtifacts = @(
        @{ File = 'plaza_contract.wasm'; Dest = 'plaza_contract.wasm'; Package = 'plaza-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_delegate.wasm'; Dest = 'plaza_delegate.wasm'; Package = 'plaza-delegate'; Profile = 'release'; IsDelegate = $true },
        @{ File = 'plaza_dm_delegate.wasm'; Dest = 'plaza_dm_delegate.wasm'; Package = 'plaza-dm-delegate'; Profile = 'release'; IsDelegate = $true },
        @{ File = 'plaza_dm_contract.wasm'; Dest = 'plaza_dm_contract.wasm'; Package = 'plaza-dm-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_dm_inbox_contract.wasm'; Dest = 'plaza_dm_inbox_contract.wasm'; Package = 'plaza-dm-inbox-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_topic_contract.wasm'; Dest = 'plaza_topic_contract.wasm'; Package = 'plaza-topic-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_section_contract.wasm'; Dest = 'plaza_section_contract.wasm'; Package = 'plaza-section-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_activity_contract.wasm'; Dest = 'plaza_activity_contract.wasm'; Package = 'plaza-activity-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_moderation_contract.wasm'; Dest = 'plaza_moderation_contract.wasm'; Package = 'plaza-moderation-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_profile_contract.wasm'; Dest = 'plaza_profile_contract.wasm'; Package = 'plaza-profile-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_member_contract.wasm'; Dest = 'plaza_member_contract.wasm'; Package = 'plaza-member-contract'; Profile = 'release'; IsDelegate = $false },
        @{ File = 'plaza_blob.wasm'; Dest = 'blob_contract.wasm'; Package = 'plaza-blob'; Profile = 'release'; IsDelegate = $false }
    )
    $stalePackages = @()
    foreach ($artifact in $wasmArtifacts) {
        $wasmPath = Join-Path $repoRoot "ui\public\contracts\$($artifact.Dest)"
        $sources = $artifactSources[$artifact.File] |
            ForEach-Object { Join-Path $repoRoot $_ } |
            Where-Object { Test-Path $_ }
        $newestSource = Get-ChildItem $sources -Recurse -Filter *.rs |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
        if ((Test-Path $wasmPath) -and $newestSource -and
            (Get-Item $wasmPath).LastWriteTime -ge $newestSource.LastWriteTime) {
            Write-Host "Contract $($artifact.Dest) is up to date."
            continue
        }
        if ($artifact.IsDelegate -and (Test-Path $wasmPath) -and -not $RebuildDelegates) {
            Write-Warning "Skipping delegate rebuild for $($artifact.Dest) to preserve delegate key (use 'wasm-tool sync' or pass -RebuildDelegates to overwrite)."
            continue
        }
        if ($artifact.File -eq 'plaza_blob.wasm' -and (Test-Path $wasmPath) -and -not $AcceptBlobRekey) {
            Write-Warning "Skipping blob contract rebuild to avoid re-keying images (pass -AcceptBlobRekey to overwrite)."
            continue
        }
        if ($artifact.IsDelegate) {
            Write-Warning "Rebuilding delegate $($artifact.Dest) via wasm-tool sync; ensure old delegate keys are registered in legacy_delegates.toml / legacy_dm_delegates.toml."
        }
        $stalePackages += $artifact.Package
    }
    if ($stalePackages.Count -gt 0) {
        Write-Host ("Rebuilding contracts reproducibly via wasm-tool sync: {0}" -f ($stalePackages -join ', '))
        $syncArgs = @('run', '--locked', '--manifest-path', (Join-Path $repoRoot 'tools\wasm-tool\Cargo.toml'), '--', 'sync', '--only') + $stalePackages
        & cargo @syncArgs
        if ($LASTEXITCODE -ne 0) { throw "wasm-tool sync failed." }
    }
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
    & $dx build --package plaza-ui --base-path "/v1/contract/web/$contractId/" --release --debug-symbols false
} else {
    & $dx build --package plaza-ui --base-path "/v1/contract/web/$contractId/" --profile $buildProfile --debug-symbols false
}
$dxExit = $LASTEXITCODE
if ($savedRustcWrapper) { $env:RUSTC_WRAPPER = $savedRustcWrapper }
if ($dxExit -ne 0) { throw "dx build failed." }
$buildTimer.Stop()
Write-Host ("Build finished in {0:n1}s" -f $buildTimer.Elapsed.TotalSeconds)

# dx writes <target>/dx/plaza-ui/<profile>/web/public.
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
$currentJs = [regex]::Match($indexHtml, 'assets/(plaza-ui-[A-Za-z0-9]+\.js)').Groups[1].Value
$currentCss = [regex]::Match($indexHtml, 'assets/(styles-[A-Za-z0-9]+\.css)').Groups[1].Value
if ($currentJs) {
    $currentJsPath = Join-Path $assetsDir $currentJs
    $jsText = Get-Content $currentJsPath -Raw
    $currentWasm = [regex]::Match($jsText, 'plaza-ui_bg-[A-Za-z0-9]+\.wasm').Value
    $stale = Get-ChildItem $assetsDir -File | Where-Object {
        ($_.Name -like 'plaza-ui-*.js' -and $_.Name -ne $currentJs) -or
        ($currentWasm -and $_.Name -like 'plaza-ui_bg-*.wasm' -and $_.Name -ne $currentWasm) -or
        ($currentCss -and $_.Name -like 'styles-*.css' -and $_.Name -ne $currentCss)
    }
    if ($stale) {
        $freed = ($stale | Measure-Object Length -Sum).Sum
        $stale | Remove-Item -Force
        Write-Host ("Removed {0} stale bundle files ({1:n0} MB)." -f $stale.Count, ($freed / 1MB))
    }
}

# Every contract and delegate WASM is already embedded inside plaza-ui_bg.wasm
# via include_bytes! (ui/src/constants.rs). Strip the duplicate public/contracts/
# copy dx places in the bundle so we do not double-ship ~6.9 MiB on every publish.
$dupContractsDir = Join-Path $publicDir.FullName 'contracts'
if (Test-Path $dupContractsDir) {
    $dupBytes = (Get-ChildItem $dupContractsDir -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    Remove-Item $dupContractsDir -Recurse -Force
    Write-Host ("Stripped duplicate public/contracts/ from bundle ({0:n1} MB saved)." -f ($dupBytes / 1MB))
}

# Publish a tiny version marker so connected clients can detect updates even
# after sleep/reconnect without downloading the full web-container state.
Set-Content -Path (Join-Path $publicDir.FullName 'version.txt') -Value "$chosenVersion" -NoNewline -Encoding ascii

# Build the tar.xz exactly like deploy-tool: entries relative to public, no ./.
# For local dev deploys use fast multi-threaded xz (level 1, all cores);
# production keeps the default size-focused compression.
$items = Get-ChildItem $publicDir.FullName -Force | Select-Object -ExpandProperty Name
if (-not $items) { throw "The public directory is empty." }
if (Test-Path $archive) { Remove-Item $archive -Force }
if ($Production) {
    & tar -cJf $archive -C $publicDir.FullName @items
} else {
    $tarVersion = (& tar --version 2>$null) -join ' '
    if ($tarVersion -match 'bsdtar') {
        & tar -cJf $archive --options "xz:compression-level=1,xz:threads=0" -C $publicDir.FullName @items
    } else {
        $prevXzOpt = $env:XZ_OPT
        $env:XZ_OPT = '-1 -T0'
        try {
            & tar -cJf $archive -C $publicDir.FullName @items
        } finally {
            $env:XZ_OPT = $prevXzOpt
        }
    }
}
if ($LASTEXITCODE -ne 0) { throw "tar failed to create $archive." }

Write-Host "Signing web container..."
$env:PROJECT_ID = $projectId
& $webContainerTool sign --input $archive --output $metadata --parameters $parameters --version $chosenVersion
if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed." }

# webapp.state = u64be(metadata len) + metadata + u64be(archive len) + archive.
$metadataBytes = [IO.File]::ReadAllBytes($metadata)
$archiveBytes = [IO.File]::ReadAllBytes($archive)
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
    [IO.File]::WriteAllBytes($state, $stream.ToArray())
} finally {
    $lengthWriter.Dispose()
    $archiveLength.Dispose()
    $writer.Dispose()
    $stream.Dispose()
}

# Match deploy-tool: reserve the version even if the publish below fails.
Set-Content -Path $versionFile -Value ($chosenVersion + 1)

Write-Host "Publishing..."
& (Join-Path $repoRoot 'publish-only.ps1') -StateDir $StateDir -Fdev $fdev
if ($LASTEXITCODE -ne 0) { throw "publish-only failed." }

foreach ($apiPort in $ExtraApiPorts) {
    if ($apiPort -le 0) { continue }
    Write-Host "Publishing to API port $apiPort..."
    & (Join-Path $repoRoot 'publish-only.ps1') -StateDir $StateDir -Fdev $fdev -ApiPort $apiPort
    if ($LASTEXITCODE -ne 0) { throw "publish-only failed for API port $apiPort." }
}

Write-Host "Deployed version $chosenVersion."
