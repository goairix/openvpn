# Cross-platform PowerShell checks; no host network settings are changed.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
foreach ($file in @('install.ps1','forwarding.ps1')) {
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root $file),[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw ($errors | Out-String) }
}
# Exercise actual forwarding script with isolated network cmdlets.
$global:changes = @()
function Get-NetIPAddress { param($AddressFamily,$IPAddress,$ErrorAction)
    if ($IPAddress -eq '192.0.2.24') { [pscustomobject]@{InterfaceAlias='LAN';InterfaceIndex=19} }
    elseif ($IPAddress -eq '10.68.0.2') { [pscustomobject]@{InterfaceAlias='wg-012345abcdef';InterfaceIndex=2} }
}
function Get-NetIPInterface { param($InterfaceIndex,$AddressFamily)
    [pscustomobject]@{Forwarding='Disabled'}
}
function Set-NetIPInterface { param($InterfaceIndex,$AddressFamily,$Forwarding,$WeakHostSend,$WeakHostReceive)
    $global:changes += [pscustomobject]@{Index=$InterfaceIndex;Forwarding=$Forwarding;Send=$WeakHostSend;Receive=$WeakHostReceive}
}
& (Join-Path $root 'forwarding.ps1') -TunnelAddress '10.68.0.2' -LanAddress '192.0.2.24' -TunnelAlias 'wg-012345abcdef'
if (@($changes | Where-Object { $_.Index -eq 19 -and $_.Send -eq 'Enabled' }).Count -ne 1) { throw 'Missing LAN return-path setting' }
if (@($changes | Where-Object { $_.Index -eq 2 -and $_.Send -eq 'Enabled' -and $_.Receive -eq 'Enabled' }).Count -ne 1) { throw 'Missing tunnel settings' }
if (@($changes | Where-Object { $_.Index -notin @(2,19) }).Count) { throw 'Changed unrelated interface' }
$global:changes=@()
& (Join-Path $root 'forwarding.ps1') -TunnelAddress '10.68.0.2' -LanAddress '192.0.2.24' -TunnelAlias 'company-vpn'
if ($changes.Count) { throw 'Modified interfaces for mismatched alias' }
$failed=$false
try { & (Join-Path $root 'forwarding.ps1') -TunnelAddress '10.68.0.2' -LanAddress '10.68.0.2' -TunnelAlias 'wg-012345abcdef' } catch { $failed=$true }
if (!$failed -or $changes.Count) { throw 'Did not reject same LAN/tunnel interface' }
Write-Host 'PowerShell syntax and interface isolation checks passed.'

# Run installer lifecycle with filesystem-backed state and mocked Windows facilities.
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('wg-site-test-' + [guid]::NewGuid())
$env:ProgramData = Join-Path $testRoot 'data'
$env:ProgramFiles = Join-Path $testRoot 'programs'
$bin = Join-Path $env:ProgramFiles 'WireGuard'
New-Item -ItemType Directory -Path $bin -Force | Out-Null
$publicKey = ('A' * 43) + '='
$wgPath=Join-Path $bin 'wg.exe'
"#!/bin/sh`necho '$publicKey'" | Set-Content $wgPath
"#!/bin/sh`nexit 0" | Set-Content (Join-Path $bin 'wireguard.exe')
& chmod +x $wgPath (Join-Path $bin 'wireguard.exe')
$package = Join-Path $testRoot 'package'
New-Item -ItemType Directory -Path $package | Out-Null
Copy-Item (Join-Path $root 'forwarding.ps1') $package
# Remove only the elevation directive in the isolated test copy; production retains it.
$scriptText=(Get-Content -Raw (Join-Path $root 'install.ps1')).Replace('#Requires -RunAsAdministrator','')
$scriptText | Set-Content (Join-Path $package 'install.ps1')
'[Interface]' | Set-Content (Join-Path $package 'wg-012345abcdef.conf')
@{DeploymentID='wg-012345abcdef';AccessMode='lan';SiteID='site-abc';LanAddress='192.0.2.24';TunnelAddress='10.68.0.2';PublicKey=$publicKey;RemotePrefixes=@('10.68.0.0/24')} | ConvertTo-Json | Set-Content (Join-Path $package 'node.json')
$global:taskExists=$false; $global:ruleExists=$false; $global:serviceType='Manual'; $global:serviceExists=$true
$global:serviceMarker=Join-Path $testRoot 'service-created'
@"
#!/bin/sh
case "`$1" in
/installtunnelservice) touch '$global:serviceMarker';;
/uninstalltunnelservice) rm -f '$global:serviceMarker';;
esac
"@ | Set-Content (Join-Path $bin 'wireguard.exe')
$global:changes=@()
$global:otherServices=@()
$global:failTask=$false
function icacls.exe { $global:LASTEXITCODE=0 }
function Get-NetIPInterface { param($InterfaceIndex,$AddressFamily)
    $i=[pscustomobject]@{InterfaceIndex=$InterfaceIndex;InterfaceAlias=$(if ($InterfaceIndex -eq 2) {'wg-012345abcdef'} else {'LAN'});Forwarding='Disabled';WeakHostSend='Disabled';WeakHostReceive='Disabled'}
    foreach ($change in @($global:changes | Where-Object Index -EQ $InterfaceIndex)) {
        if ($change.Forwarding) { $i.Forwarding=$change.Forwarding }
        if ($change.Send) { $i.WeakHostSend=$change.Send }
        if ($change.Receive) { $i.WeakHostReceive=$change.Receive }
    }
    $i
}
function Get-Service { param($Name,$ErrorAction) if ($Name -eq 'WireGuardTunnel$*') { return $global:otherServices }; if ($global:serviceExists -or (Test-Path $global:serviceMarker)) { [pscustomobject]@{Name=$Name;Status='Running';StartType=$global:serviceType} } }
function Set-Service { param($Name,$StartupType) $global:serviceType=$StartupType }
function Start-Service { param($Name) }
function Get-ScheduledTask { param($TaskName,$ErrorAction) if ($global:taskExists) { [pscustomobject]@{TaskName=$TaskName} } }
function New-ScheduledTaskAction { param($Execute,$Argument) if ($Argument -notmatch 'ExpectedPublicKey') { throw 'Repair task missing credential guard' }; 'action' }
function New-ScheduledTaskTrigger { param([switch]$AtStartup,[switch]$Once,$At,$RepetitionInterval) 'trigger' }
function Register-ScheduledTask { param($TaskName,$Action,$Trigger,$User,$RunLevel,[switch]$Force) if ($global:failTask) { throw 'Simulated task failure' }; $global:taskExists=$true }
function Get-ScheduledTaskInfo { param($TaskName) [pscustomobject]@{LastTaskResult=0} }
function Stop-ScheduledTask { param($TaskName) }
function Unregister-ScheduledTask { param($TaskName,$Confirm) $global:taskExists=$false }
function Get-NetTCPConnection { param($State,$LocalPort,$ErrorAction) [pscustomobject]@{LocalPort=3389} }
function Get-NetFirewallRule { param($Name,$ErrorAction) if ($global:ruleExists) { [pscustomobject]@{Name=$Name} } }
function New-NetFirewallRule { throw 'Installer must not create business firewall rules' }
function Remove-NetFirewallRule { param($Name) $global:ruleExists=$false }
try {
    & (Join-Path $package 'install.ps1') -Action Install
    $installed=Join-Path $env:ProgramData 'OpenVPNManagement/Nodes/wg-012345abcdef'
    $first=Get-Content -Raw (Join-Path $installed 'installed.json')
    $savedChanges=$global:changes
    $global:changes=@()
    $checkFailed=$false
    try { & (Join-Path $installed 'install.ps1') -Action Check } catch { $checkFailed=$true }
    $global:changes=$savedChanges
    if (!$checkFailed) { throw 'Check accepted missing forwarding/return-path settings' }

    & (Join-Path $package 'install.ps1') -Action Install
    if ($first -ne (Get-Content -Raw (Join-Path $installed 'installed.json'))) { throw 'Reinstall overwrote original settings' }
    if (!$global:taskExists -or $global:ruleExists) { throw 'Missing repair or unsolicited firewall rule' }
    & (Join-Path $installed 'install.ps1') -Action Uninstall
    if ((Test-Path $installed) -or $global:taskExists -or $global:ruleExists -or $global:serviceType -ne 'Manual') { throw 'Uninstall did not restore owned state' }
    if (!($changes | Where-Object { $_.Index -eq 19 -and $_.Send -eq 'Disabled' })) { throw 'LAN settings not restored' }
    $global:serviceExists=$false
    $global:failTask=$true; $failed=$false
    try { & (Join-Path $package 'install.ps1') -Action Install } catch { $failed=$true }
    if (!$failed -or !(Test-Path (Join-Path $installed 'installed.json'))) { throw 'Interrupted installation lost recovery state' }
    $global:failTask=$false
    & (Join-Path $package 'install.ps1') -Action Install
    $owned=Get-Content -Raw (Join-Path $installed 'installed.json') | ConvertFrom-Json
    if (!$owned.CreatedService -or !(Test-Path $global:serviceMarker)) { throw 'Fresh install did not own its service' }
    & (Join-Path $installed 'install.ps1') -Action Uninstall
    if (Test-Path $global:serviceMarker) { throw 'Owned service was not uninstalled' }
    $global:changes=@()
    $metadata=Get-Content -Raw (Join-Path $package 'node.json') | ConvertFrom-Json
    $metadata.AccessMode='tunnel';$metadata.LanAddress=''
    $metadata | ConvertTo-Json | Set-Content (Join-Path $package 'node.json')
    & (Join-Path $package 'install.ps1') -Action Install
    if ($global:changes.Count -ne 0 -or $global:taskExists -or $global:ruleExists) { throw 'Tunnel-only mode changed forwarding or firewall' }
    & (Join-Path $installed 'install.ps1') -Action Uninstall
    if ($global:changes.Count -ne 0) { throw 'Tunnel uninstall changed interfaces' }
    # An old differently named service must not be silently taken over.
    $global:otherServices=@([pscustomobject]@{Name='WireGuardTunnel$home-site'})
    $rejected=$false
    try { & (Join-Path $package 'install.ps1') -Action Install } catch { $rejected=$true }
    if (!$rejected -or (Test-Path $installed)) { throw 'Duplicate credential was installed under a new name' }
    $global:otherServices=@()
    # Repeating uninstall must leave unrelated state intact and fail before mutations.
    $before=$changes.Count; $rejected=$false
    try { & (Join-Path $package 'install.ps1') -Action Uninstall } catch { $rejected=$true }
    if (!$rejected -or $changes.Count -ne $before) { throw 'Repeated uninstall modified interfaces' }
    $global:serviceExists=$true
    "#!/bin/sh`nexit 1" | Set-Content $wgPath
    $rejected=$false
    try { & (Join-Path $package 'install.ps1') -Action Install } catch { $rejected=$true }
    if (!$rejected -or (Test-Path $installed)) { throw 'Stopped foreign service was overwritten' }
    "#!/bin/sh`necho 'different-key'" | Set-Content $wgPath
    $before=$changes.Count; $rejected=$false
    try { & (Join-Path $package 'install.ps1') -Action Install } catch { $rejected=$true }
    if (!$rejected -or $changes.Count -ne $before -or (Test-Path $installed)) { throw 'Foreign tunnel was changed' }
    Write-Host 'Installer reuse, repeat install, uninstall restoration and foreign identity rejection passed.'
} finally { Remove-Item -LiteralPath $testRoot -Recurse -Force }
