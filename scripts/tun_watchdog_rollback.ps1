<#
.SYNOPSIS
    Safety Watchdog & Timed Auto-Rollback Script for LLM Gateway Local TUN (`llm-gw-tun`).
.DESCRIPTION
    Automatically stops the LLM Gateway TUN interface and deletes all injected /2 or /0
    routes on `llm-gw-tun` after `-TimeoutSeconds` (default 90s), OR immediately if
    `-RollbackNow` is passed, OR if `-CheckConnectivity` detects loss of remote reachability.
    This prevents host networking or remote LLM API connectivity from ever staying disrupted.
.EXAMPLE
    # Arm a 60-second auto-rollback timer before running a live TUN test:
    powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -TimeoutSeconds 60

    # Immediately roll back all LLM Gateway TUN routes:
    powershell -ExecutionPolicy Bypass -File .\scripts\tun_watchdog_rollback.ps1 -RollbackNow
#>
param(
    [int]$TimeoutSeconds = 90,
    [string]$InterfaceName = "llm-gw-tun",
    [string]$GatewayApiBase = "http://127.0.0.1:4000",
    [switch]$RollbackNow,
    [switch]$CheckConnectivity,
    [int]$CheckIntervalSeconds = 5,
    [string]$CancelFlagFile = ""
)

$ErrorActionPreference = "SilentlyContinue"
$LogFile = Join-Path $PSScriptRoot "..\data\tun_watchdog.log"
New-Item -ItemType Directory -Force -Path (Split-Path $LogFile) | Out-Null

function Write-WatchdogLog([string]$msg) {
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $msg"
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    Write-Output $line
}

function Invoke-TunRollback([string]$reason) {
    Write-WatchdogLog "TRIGGERING TUN ROLLBACK: $reason"

    # 1. Gracefully ask running gateway API to stop TUN & release Wintun adapter
    try {
        Invoke-RestMethod -Method Post -Uri "$GatewayApiBase/api/tun/stop" -TimeoutSec 3 | Out-Null
        Write-WatchdogLog "Called POST $GatewayApiBase/api/tun/stop successfully."
    } catch {
        Write-WatchdogLog "Gateway API stop call skipped/failed ($($_.Exception.Message)); proceeding with OS route cleanup."
    }

    # 2. Force-delete any /2, /1, or /0 routes attached to llm-gw-tun via netsh and Remove-NetRoute
    $cidrs = @("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2", "0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/0")
    foreach ($cidr in $cidrs) {
        netsh interface ipv4 delete route $cidr $InterfaceName store=active 2>$null | Out-Null
        netsh interface ipv4 delete route $cidr $InterfaceName 2>$null | Out-Null
    }

    $routes = Get-NetRoute -AddressFamily IPv4 -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
    if ($routes) {
        foreach ($r in $routes) {
            Remove-NetRoute -InterfaceIndex $r.InterfaceIndex -DestinationPrefix $r.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue
        }
        Write-WatchdogLog "Removed remaining NetRoute entries on '$InterfaceName'."
    }

    # 3. Restore sing-box TUN Forwarding -> Enabled (both ActiveStore & PersistentStore to heal legacy poisoning)
    #    and 0.0.0.0/0 RouteMetric -> 0 (ActiveStore), then clean up rollback journal file.
    $sbIfs = Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -like "*sing*" }
    foreach ($si in $sbIfs) {
        if ($si.Forwarding -ne "Enabled") {
            netsh interface ipv4 set interface $si.InterfaceIndex forwarding=enabled store=active 2>$null | Out-Null
            Set-NetIPInterface -InterfaceIndex $si.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled -PolicyStore ActiveStore -ErrorAction SilentlyContinue
            Write-WatchdogLog "Restored $($si.InterfaceAlias) (ifIndex=$($si.InterfaceIndex)) ActiveStore Forwarding -> Enabled."
        }
        $pIf = Get-NetIPInterface -InterfaceIndex $si.InterfaceIndex -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($pIf -and $pIf.Forwarding -ne "Enabled") {
            netsh interface ipv4 set interface $si.InterfaceIndex forwarding=enabled store=persistent 2>$null | Out-Null
            Set-NetIPInterface -InterfaceIndex $si.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled -PolicyStore PersistentStore -ErrorAction SilentlyContinue
            Write-WatchdogLog "Healed $($si.InterfaceAlias) (ifIndex=$($si.InterfaceIndex)) PersistentStore Forwarding -> Enabled."
        }
        $sbRoute = Get-NetRoute -InterfaceIndex $si.InterfaceIndex -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($sbRoute -and $sbRoute.RouteMetric -ne 0) {
            Set-NetRoute -InterfaceIndex $si.InterfaceIndex -DestinationPrefix "0.0.0.0/0" -RouteMetric 0 -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
            Write-WatchdogLog "Restored $($si.InterfaceAlias) (ifIndex=$($si.InterfaceIndex)) 0.0.0.0/0 RouteMetric -> 0."
        }
    }

    $JournalFile = Join-Path $PSScriptRoot "..\data\tun_rollback_state.json"
    if (Test-Path $JournalFile) {
        Remove-Item -Force -Path $JournalFile -ErrorAction SilentlyContinue
        Write-WatchdogLog "Removed rollback journal ($JournalFile)."
    }

    # 4. Verify remaining default route exists
    $remaining = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
        Select-Object InterfaceAlias, NextHop, RouteMetric
    Write-WatchdogLog ("Rollback complete. Active 0.0.0.0/0 routes: " + (($remaining | ForEach-Object { "$($_.InterfaceAlias)->$($_.NextHop)" }) -join ", "))
}

if ($RollbackNow) {
    Invoke-TunRollback "Manual -RollbackNow invoked"
    exit 0
}

Write-WatchdogLog "Watchdog armed: auto-rollback '$InterfaceName' in ${TimeoutSeconds}s (CheckConnectivity=$CheckConnectivity)."

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    if ($CancelFlagFile -and (Test-Path $CancelFlagFile)) {
        Write-WatchdogLog "Cancel flag detected ($CancelFlagFile). Performing clean rollback and exiting."
        Invoke-TunRollback "Cancel flag requested clean rollback"
        exit 0
    }

    if ($CheckConnectivity) {
        $ok = $false
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $iar = $tcp.BeginConnect("1.1.1.1", 443, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(2500, $false) -and $tcp.Connected) {
                $ok = $true
            }
            $tcp.Close()
        } catch {
            $ok = $false
        }
        if (-not $ok) {
            Invoke-TunRollback "Connectivity check to 1.1.1.1:443 failed!"
            exit 0
        }
    }

    $remainingSec = [Math]::Ceiling(($deadline - (Get-Date)).TotalSeconds)
    if ($remainingSec -le 0) { break }
    $sleepSec = [Math]::Min($CheckIntervalSeconds, $remainingSec)
    Start-Sleep -Seconds $sleepSec
}

Invoke-TunRollback "Timed auto-rollback deadline (${TimeoutSeconds}s) reached"
exit 0
