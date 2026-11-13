#Requires -RunAsAdministrator
param([ValidateSet('Install','Check','Uninstall')][string]$Action = 'Install')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Join-Path $env:ProgramData 'OpenVPNManagement\WireGuardSite'
$service = 'WireGuardTunnel$home-site'
$task = 'OpenVPNManagement-WireGuardSite'
$rule = 'OpenVPNManagement-WireGuardSite-RDP'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'

function Invoke-Native([string]$File, [string[]]$Arguments) {
    # Never echo command output: WireGuard errors may contain profile material.
    & $File @Arguments 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Operation failed: $([IO.Path]::GetFileName($File)) (exit $LASTEXITCODE)" }
}
function Get-Interface([string]$Address) {
    $items = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Address -ErrorAction SilentlyContinue)
    if ($items.Count -ne 1) { throw "Expected one interface for $Address" }
    Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $items[0].InterfaceIndex
}
function Save-State($State) {
    $State | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'installed.json') -Encoding UTF8
}
function Get-Settings($Interface) {
    @{ Forwarding = [string]$Interface.Forwarding; WeakHostSend = [string]$Interface.WeakHostSend; WeakHostReceive = [string]$Interface.WeakHostReceive }
}
function Restore-Settings([string]$Address, $Settings) {
    $i = Get-Interface $Address
    Set-NetIPInterface -InterfaceIndex $i.InterfaceIndex -AddressFamily IPv4 `
        -Forwarding $Settings.Forwarding -WeakHostSend $Settings.WeakHostSend -WeakHostReceive $Settings.WeakHostReceive -PolicyStore ActiveStore
}
function Assert-Identity($Config) {
    $key = & $wg show home-site public-key 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]$key -ne $Config.PublicKey) {
        throw 'Existing home-site tunnel belongs to another credential or is stopped. Start the matching tunnel or remove it before installation.'
    }
}

if (!(Test-Path -LiteralPath $wg) -or !(Test-Path -LiteralPath $wireguard)) {
    throw 'Install the official WireGuard for Windows client first, then run this script again.'
}
$configPath = if ($Action -eq 'Install') { Join-Path $PSScriptRoot 'site.json' } else { Join-Path $root 'site.json' }
$config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
foreach ($address in @($config.LanAddress, $config.TunnelAddress)) {
    if ([Net.IPAddress]::Parse($address).AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'IPv4 addresses are required' }
}
if ($config.LanAddress -eq $config.TunnelAddress -or $config.SiteID -notmatch '^site-[a-f0-9]+$' -or $config.PublicKey -notmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Invalid site metadata' }
$statePath = Join-Path $root 'installed.json'
$state = if (Test-Path -LiteralPath $statePath) { Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json } else { $null }
if ($state -and ($state.SiteID -ne $config.SiteID -or $state.PublicKey -ne $config.PublicKey -or $state.LanAddress -ne $config.LanAddress)) {
    throw 'A different site installation exists. Uninstall it using the installed script before replacing it.'
}

if ($Action -eq 'Install') {
    $lan = Get-Interface $config.LanAddress
    $existingService = Get-Service -Name $service -ErrorAction SilentlyContinue
    if ($existingService) { Assert-Identity $config }
    if (!$state) {
        if ((Test-Path -LiteralPath $root) -or (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) -or (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)) {
            throw 'Deployment directory, task or firewall rule already exists without ownership state; refusing to overwrite it.'
        }
        New-Item -ItemType Directory -Path $root | Out-Null
        Invoke-Native 'icacls.exe' @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)(F)', '*S-1-5-32-544:(OI)(CI)(F)')
        $state = [pscustomobject]@{
            SiteID=$config.SiteID; PublicKey=$config.PublicKey; LanAddress=$config.LanAddress
            Lan=(Get-Settings $lan); Tunnel=$null; CreatedService=(!$existingService)
            ServiceStartType=$(if ($existingService) { [string]$existingService.StartType } else { 'Automatic' })
        }
        Save-State $state
    }
    foreach ($name in @('home-site.conf','site.json','site.ps1','wireguard-site-forwarding.ps1')) {
        $source = Join-Path $PSScriptRoot $name
        $target = Join-Path $root $name
        if ([IO.Path]::GetFullPath($source) -ne [IO.Path]::GetFullPath($target)) { Copy-Item -LiteralPath $source -Destination $target -Force }
    }
    if (!$existingService) { Invoke-Native $wireguard @('/installtunnelservice', (Join-Path $root 'home-site.conf')) }
    Set-Service -Name $service -StartupType Automatic
    Start-Service -Name $service
    $tun = $null
    for ($attempt = 0; $attempt -lt 15; $attempt++) {
        try { $tun = Get-Interface $config.TunnelAddress; break } catch { Start-Sleep -Seconds 1 }
    }
    if (!$tun -or $tun.InterfaceAlias -ne 'home-site' -or $tun.InterfaceIndex -eq $lan.InterfaceIndex) { throw 'Expected separate LAN and home-site tunnel interfaces' }
    Assert-Identity $config
    if (!$state.Tunnel) { $state.Tunnel = Get-Settings $tun; Save-State $state }
    $forward = Join-Path $root 'wireguard-site-forwarding.ps1'
    & $forward -TunnelAddress $config.TunnelAddress -LanAddress $config.LanAddress -TunnelAlias 'home-site' -ExpectedPublicKey $config.PublicKey
    $arguments = '-NoProfile -NonInteractive -File "' + $forward + '" -TunnelAddress "' + $config.TunnelAddress + '" -LanAddress "' + $config.LanAddress + '" -TunnelAlias "home-site" -ExpectedPublicKey "' + $config.PublicKey + '"'
    $actionObject = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
    $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)))
    Register-ScheduledTask -TaskName $task -Action $actionObject -Trigger $triggers -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    # Only permit the existing RDP listener from the supported user pools, never enable RDP itself.
    if (Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue) {
        if (!(Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -Name $rule -DisplayName 'Managed WireGuard site RDP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -LocalAddress $config.LanAddress -RemoteAddress $config.RemotePrefixes -InterfaceAlias 'home-site' -Profile Any | Out-Null
        }
    }
    Write-Host 'Installation steps applied; checking local state. Keep only the protected installed copy after success; remove downloaded private copies.'
    Write-Host 'Existing matching tunnels are reused without replacing their configuration. Other LAN devices still require the router return route.'
    $Action = 'Check'
}
if ($Action -eq 'Check') {
    Assert-Identity $config
    Get-Service -Name $service | Format-Table Name,Status,StartType
    foreach ($address in @($config.LanAddress,$config.TunnelAddress)) {
        $interface = Get-Interface $address
        $interface | Format-Table InterfaceAlias,Forwarding,WeakHostReceive,WeakHostSend
        if ($interface.Forwarding -ne 'Enabled' -or $interface.WeakHostSend -ne 'Enabled' -or ($address -eq $config.TunnelAddress -and $interface.WeakHostReceive -ne 'Enabled')) {
            throw "Interface settings incomplete for $address. Run Install again or check the repair task."
        }
    }
    Get-ScheduledTaskInfo -TaskName $task | Format-List LastRunTime,LastTaskResult,NextRunTime
    & $wg show home-site latest-handshakes
    & $wg show home-site transfer
    Write-Host 'These are local checks only. Test an authorized resource from the remote client to verify connectivity.'
}
if ($Action -eq 'Uninstall') {
    if (!$state) { throw 'No ownership state found; refusing to change this computer' }
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) { Assert-Identity $config }
    # Stop the repair task before restoring saved settings.
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $task
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -Name $rule }
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
        Assert-Identity $config
        if ($state.Tunnel) { Restore-Settings $config.TunnelAddress $state.Tunnel }
        if ($state.CreatedService) { Invoke-Native $wireguard @('/uninstalltunnelservice','home-site') }
        else { Set-Service -Name $service -StartupType $state.ServiceStartType }
    }
    Restore-Settings $config.LanAddress $state.Lan
    Remove-Item -LiteralPath $root -Recurse -Force
    Write-Host 'Managed settings restored. Any pre-existing tunnel was retained. Revoke the site credential in the console if retiring this node.'
}
