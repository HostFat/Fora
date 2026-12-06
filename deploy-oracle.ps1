#!/usr/bin/env pwsh
# Deploy to the Oracle node without depending on a long-lived tunnel.
#
# The node's API is bound to 127.0.0.1:7509 on the VM. This script starts the
# tunnel supervisor on 7511 when nothing is listening, publishes, and leaves
# the supervisor running so the tunnel survives the VM's SSH session limit.
# An existing tunnel (for example tunnel-oracle.ps1) is reused.
#
# Usage:
#   pwsh ./deploy-oracle.ps1
#   pwsh ./deploy-oracle.ps1 -Version 402
#
# Environment overrides:
#   FORA_ORACLE_HOST  required (or pass -OracleHost)
#   FORA_ORACLE_USER  default ubuntu
#   FORA_ORACLE_KEY   default %USERPROFILE%\.oci\freenet-node

[CmdletBinding()]
param(
    [int]$Version = 0,
    [int]$LocalPort = 7511,
    [int]$RemotePort = 7509,
    [string]$OracleHost = $env:FORA_ORACLE_HOST,
    [string]$OracleUser = $(if ($env:FORA_ORACLE_USER) { $env:FORA_ORACLE_USER } else { 'ubuntu' }),
    [string]$KeyPath = $(
        if ($env:FORA_ORACLE_KEY) {
            $env:FORA_ORACLE_KEY
        } else {
            $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
            Join-Path $homeDir '.oci/freenet-node'
        }
    ),
    [switch]$SkipContractBuild,
    [switch]$Production,
    [switch]$SkipCss,
    [switch]$InstallStartup
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($OracleHost)) {
    throw "Oracle host is required. Pass -OracleHost or set FORA_ORACLE_HOST."
}
if ($OracleHost -match '[\r\n"&|<>^%]' -or $OracleUser -match '[\r\n"&|<>^%]' -or $KeyPath -match '[\r\n"&|<>^%]') {
    throw "OracleHost, OracleUser, and KeyPath must not contain shell metacharacters."
}

function Test-LocalPort([int]$Port) {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync('127.0.0.1', $Port)
        if ($task.Wait(500) -and $client.Connected) { return $true }
    } catch {
        # Not listening.
    } finally {
        $client.Dispose()
    }
    return $false
}

if (-not (Test-Path -LiteralPath $KeyPath)) {
    throw "SSH key not found: $KeyPath (set FORA_ORACLE_KEY)"
}

if (-not (Test-LocalPort $LocalPort)) {
    $supervisor = Join-Path $PSScriptRoot 'tunnel-oracle.ps1'
    $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    $localAppDataDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } elseif ($env:XDG_STATE_HOME) { $env:XDG_STATE_HOME } else { Join-Path $homeDir '.local/state' }
    $logPath = Join-Path $localAppDataDir 'fora-oracle-tunnel.log'
    if ($InstallStartup) {
        Write-Host "Installing and starting the tunnel from the Startup folder..."
        $startup = [Environment]::GetFolderPath('Startup')
        $launcher = Join-Path $startup 'Fora-Oracle-Tunnel.cmd'
        $content = "@echo off`r`npwsh -NoProfile -WindowStyle Hidden -File `"$supervisor`" -LocalPort $LocalPort -RemotePort $RemotePort -OracleHost `"$OracleHost`" -OracleUser `"$OracleUser`" -KeyPath `"$KeyPath`"`r`n"
        if (-not (Test-Path -LiteralPath $launcher) -or
            (Get-Content -Raw -LiteralPath $launcher) -ne $content) {
            Set-Content -LiteralPath $launcher -Value $content -NoNewline -Encoding ascii
        }
        Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $launcher)
    } else {
        Write-Host "Starting background tunnel supervisor on 127.0.0.1:$LocalPort..."
        $argString = "-NoProfile -File `"$supervisor`" -LocalPort $LocalPort -RemotePort $RemotePort -OracleHost `"$OracleHost`" -OracleUser `"$OracleUser`" -KeyPath `"$KeyPath`""
        $startParams = @{
            FilePath     = 'pwsh'
            ArgumentList = $argString
        }
        if (($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows) {
            $startParams['WindowStyle'] = 'Hidden'
        }
        Start-Process @startParams
    }
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline -and -not (Test-LocalPort $LocalPort)) {
        Start-Sleep -Milliseconds 300
    }
    if (-not (Test-LocalPort $LocalPort)) {
        throw "The tunnel did not open port $LocalPort within 25 seconds. See $logPath."
    }
    Write-Host "Tunnel open on 127.0.0.1:$LocalPort."
} else {
    Write-Host "Reusing the tunnel already listening on 127.0.0.1:$LocalPort."
}

$deploy = Join-Path $PSScriptRoot 'deploy-fast.ps1'
$deployParams = @{
    Version       = $Version
    ExtraApiPorts = $LocalPort
}
if ($SkipContractBuild) { $deployParams['SkipContractBuild'] = $true }
if ($Production) { $deployParams['Production'] = $true }
if ($SkipCss) { $deployParams['SkipCss'] = $true }
& $deploy @deployParams
