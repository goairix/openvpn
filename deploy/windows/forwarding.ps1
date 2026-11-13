# Run as SYSTEM on the dedicated access node. Reapply after WireGuard recreates its adapter.
param(
    [Parameter(Mandatory=$true)][string]$TunnelAddress,
    [Parameter(Mandatory=$true)][string]$LanAddress,
    [Parameter(Mandatory=$true)][string]$TunnelAlias,
    [string]$ExpectedPublicKey = ''
)
$ErrorActionPreference = 'Stop'
foreach ($address in @($TunnelAddress, $LanAddress)) {
    if ([System.Net.IPAddress]::Parse($address).AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw 'Only IPv4 addresses are supported'
    }
}
$lan = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $LanAddress -ErrorAction SilentlyContinue)
$tun = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $TunnelAddress -ErrorAction SilentlyContinue |
    Where-Object InterfaceAlias -EQ $TunnelAlias)
# The scheduled retry waits for the service; it must never select another VPN or interface by index.
if ($tun.Count -eq 0) { exit 0 }
if ($lan.Count -ne 1 -or $tun.Count -ne 1 -or $lan[0].InterfaceIndex -eq $tun[0].InterfaceIndex) {
    throw 'Expected unique and separate LAN and WireGuard interfaces'
}
# Managed installations bind repair to the installed credential, not just an adapter name.
if ($ExpectedPublicKey) {
    $wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
    $key = & $wg show $TunnelAlias public-key 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]$key -ne $ExpectedPublicKey) { throw 'Site credential changed; refusing to configure interfaces' }
}
foreach ($index in @($lan[0].InterfaceIndex, $tun[0].InterfaceIndex)) {
    $current = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4
    if ($current.Forwarding -ne 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Forwarding Enabled -PolicyStore ActiveStore
    }
}
# LAN-sourced replies must be allowed to select the tunnel instead of the LAN default route.
Set-NetIPInterface -InterfaceIndex $lan[0].InterfaceIndex -AddressFamily IPv4 -WeakHostSend Enabled -PolicyStore ActiveStore
# Accept requests addressed to this node's LAN IP on the tunnel and send replies through it.
Set-NetIPInterface -InterfaceIndex $tun[0].InterfaceIndex -AddressFamily IPv4 `
    -WeakHostReceive Enabled -WeakHostSend Enabled -PolicyStore ActiveStore
