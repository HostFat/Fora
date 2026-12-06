#!/usr/bin/env pwsh
# Keep the Oracle API tunnel alive. The VM closes long SSH sessions after a
# few hours; this supervisor restarts ssh whenever it exits.
#
# Usage:
#   pwsh ./tunnel-oracle.ps1
#   pwsh ./tunnel-oracle.ps1 -LocalPort 7511
#
# To survive closing this terminal, register it as a logon task once:
#   $action = New-ScheduledTaskAction -Execute 'pwsh.exe' `
#       -Argument '-NoProfile -File "<repo>\tunnel-oracle.ps1"'
#   $trigger = New-ScheduledTaskTrigger -AtLogOn
#   Register-ScheduledTask -TaskName 'Fora Oracle tunnel' `
#       -Action $action -Trigger $trigger -Description 'Keeps the Fora Oracle API tunnel alive'
#
# Environment overrides are the same as deploy-oracle.ps1.

[CmdletBinding()]
param(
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
    )
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($OracleHost)) {
    throw "Oracle host is required. Pass -OracleHost or set FORA_ORACLE_HOST."
}
$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$localAppDataDir = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } elseif ($env:XDG_STATE_HOME) { $env:XDG_STATE_HOME } else { Join-Path $homeDir '.local/state' }
New-Item -ItemType Directory -Force -Path $localAppDataDir | Out-Null
$logPath = Join-Path $localAppDataDir 'fora-oracle-tunnel.log'
$maxLogBytes = 512 * 1024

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

function Write-Log([string]$Message) {
    $line = "{0:u} {1}" -f (Get-Date), $Message
    Write-Host $line
    if ((Test-Path -LiteralPath $logPath) -and (Get-Item -LiteralPath $logPath).Length -ge $maxLogBytes) {
        Move-Item -LiteralPath $logPath -Destination "$logPath.old" -Force
    }
    Add-Content -LiteralPath $logPath -Value $line -Encoding utf8
}

if (-not (Test-Path -LiteralPath $KeyPath)) {
    throw "SSH key not found: $KeyPath (set FORA_ORACLE_KEY)"
}
if (Test-LocalPort $LocalPort) {
    Write-Log "Port $LocalPort is already served by another tunnel; leaving it alone."
    exit 0
}

$backoffSeconds = 5
while ($true) {
    $startedAt = Get-Date
    Write-Log "Starting tunnel $LocalPort -> ${OracleHost}:${RemotePort}"
    & ssh -N `
        -o BatchMode=yes `
        -o ExitOnForwardFailure=yes `
        -o ServerAliveInterval=20 `
        -o ServerAliveCountMax=3 `
        -i $KeyPath `
        -L "${LocalPort}:127.0.0.1:${RemotePort}" `
        -- `
        "$OracleUser@$OracleHost"
    $elapsed = ((Get-Date) - $startedAt).TotalSeconds
    if ($elapsed -ge 30) {
        $backoffSeconds = 5
    }
    Write-Log "Tunnel exited with code $LASTEXITCODE after $([int]$elapsed)s; retrying in $backoffSeconds seconds."
    Start-Sleep -Seconds $backoffSeconds
    $backoffSeconds = [Math]::Min($backoffSeconds * 2, 60)
    $waitedBusy = $false
    while (Test-LocalPort $LocalPort) {
        if (-not $waitedBusy) {
            Write-Log "Port $LocalPort is currently held by another process; waiting for it to become free."
            $waitedBusy = $true
        }
        Start-Sleep -Seconds 5
    }
}
