#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Phase 0: makes two short, reversible changes and checks that Windows
    records them.
.DESCRIPTION
    THIS SCRIPT CHANGES THE PC, unlike the other Phase 0 scripts:
      1. Creates a disabled local account, adds it to Administrators, then
         removes it from the group and deletes it.
      2. Turns off one firewall profile that no network is using, for about
         three seconds, then turns it on again.
    Each change is undone even if a later step fails. The events are saved as
    XML in captures\, which Git ignores because it holds real personal data.
.EXAMPLE
    powershell -NoProfile -File agent\scripts\trigger-changes.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$AccountName = 'acessometro-test'
$AdministratorsSid = 'S-1-5-32-544'
$FirewallLog = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
$start = [DateTime]::UtcNow

function Get-EventField([xml]$Xml, [string]$Name) {
    $node = $Xml.SelectSingleNode("//*[local-name()='Data' and @Name='$Name']")
    if ($null -eq $node) { return '' }
    return $node.InnerText
}

function Test-AccountChange {
    if (Get-LocalUser | Where-Object { $_.Name -eq $AccountName }) {
        throw "An account named $AccountName already exists. Nothing was changed."
    }
    # Random password, never shown. The account is disabled from the start.
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    $password = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force

    $user = New-LocalUser -Name $AccountName -Password $password -Disabled `
        -Description 'Temporary Acessometro test account'
    try {
        Add-LocalGroupMember -SID $AdministratorsSid -Member $user.SID.Value
        Remove-LocalGroupMember -SID $AdministratorsSid -Member $user.SID.Value
    }
    finally {
        # Deleting the account also ends any group membership left behind.
        Remove-LocalUser -SID $user.SID
    }
    if (Get-LocalUser | Where-Object { $_.Name -eq $AccountName }) {
        throw "The account $AccountName is still there. Delete it by hand."
    }
    return $user.SID.Value
}

function Test-FirewallChange {
    $inUse = @(Get-NetConnectionProfile | ForEach-Object {
        if ("$($_.NetworkCategory)" -eq 'DomainAuthenticated') { 'Domain' }
        else { "$($_.NetworkCategory)" }
    })
    $target = Get-NetFirewallProfile | Where-Object {
        "$($_.Enabled)" -eq 'True' -and $_.Name -notin $inUse
    } | Select-Object -First 1
    if ($null -eq $target) { throw 'No unused firewall profile is on. Firewall left unchanged.' }

    try {
        Set-NetFirewallProfile -Name $target.Name -Enabled False
        Start-Sleep -Seconds 3
    }
    finally {
        Set-NetFirewallProfile -Name $target.Name -Enabled True
    }
    $after = Get-NetFirewallProfile | Where-Object { $_.Name -eq $target.Name }
    if ("$($after.Enabled)" -ne 'True') {
        throw "Firewall profile $($target.Name) is still OFF. Turn it on in Windows Security."
    }
    return $target.Name
}

$accountSid = ''
$firewallProfile = ''
$failed = $false
try { $accountSid = Test-AccountChange; 'Account test: done, account deleted.' }
catch { $failed = $true; "Account test FAILED: $($_.Exception.Message)" }
try { $firewallProfile = Test-FirewallChange; "Firewall test: done, profile $firewallProfile is on again." }
catch { $failed = $true; "Firewall test FAILED: $($_.Exception.Message)" }

Start-Sleep -Seconds 2
$events = @()
foreach ($query in @(
        @{ LogName = 'Security'; Id = 4720, 4726, 4732; StartTime = $start.ToLocalTime() }
        @{ LogName = $FirewallLog; StartTime = $start.ToLocalTime() }
    )) {
    try { $events += @(Get-WinEvent -FilterHashtable $query) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $failed = $true
            "Could not read $($query.LogName)."
        }
    }
}

$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$folder = Join-Path (Join-Path $root 'captures') $start.ToString("yyyyMMdd'T'HHmmss'Z'")
$null = New-Item -ItemType Directory -Path $folder -Force
$utf8 = New-Object Text.UTF8Encoding($false)

''
'Events recorded'
$events | Sort-Object TimeCreated | ForEach-Object {
    $text = $_.ToXml()
    $xml = [xml]$text
    $prefix = 'firewall'
    $detail = ''
    if ($_.LogName -eq 'Security') {
        $prefix = 'security'
        $field = 'TargetSid'
        if ($_.Id -eq 4732) { $field = 'MemberSid' }
        $detail = 'other account'
        if ($accountSid -and (Get-EventField $xml $field) -eq $accountSid) { $detail = 'test account' }
        if ($_.Id -eq 4732 -and (Get-EventField $xml 'TargetSid') -eq $AdministratorsSid) {
            $detail += ', Administrators'
        }
    }
    elseif ($_.Id -in 2003, 2082) {
        $parts = foreach ($name in 'Profiles', 'SettingType', 'SettingValue') {
            $value = Get-EventField $xml $name
            if ($value -notmatch '^[0-9A-Fa-fx]{1,16}$') { $value = '(other)' }
            "$name=$value"
        }
        $detail = $parts -join ' '
    }
    [IO.File]::WriteAllText((Join-Path $folder "$prefix-$($_.Id)-$($_.RecordId).xml"), $text, $utf8)
    [pscustomobject]@{ Time = $_.TimeCreated.ToString('HH:mm:ss'); Log = $prefix; Id = $_.Id; Detail = $detail }
} | Format-Table -AutoSize | Out-String -Width 160

"Saved in $folder (real personal data: do not share or commit)"
if ($failed) { 'Something FAILED: read the messages above.'; exit 1 }
