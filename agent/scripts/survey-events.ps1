#Requires -Version 5.1
<#
.SYNOPSIS
    Phase 0 survey: shows which security events Windows recorded recently.
.DESCRIPTION
    Read-only. Prints counts and times only: no user names, accounts, machine
    names, IP addresses or message text. Writes no files.
    Run it elevated to include the Security log.
.PARAMETER Days
    How many days to look back. Default: 7.
.EXAMPLE
    powershell -NoProfile -File agent\scripts\survey-events.ps1
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)]
    [int]$Days = 7
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Security = 'Security'
$Auditing = 'Microsoft-Windows-Security-Auditing'
$Lsm      = 'Microsoft-Windows-TerminalServices-LocalSessionManager'
$Defender = 'Microsoft-Windows-Windows Defender'
$Firewall = 'Microsoft-Windows-Windows Firewall With Advanced Security'

# Reads one field by name from the event XML (EventData or UserData).
function Get-EventField([xml]$Xml, [string]$Name) {
    $node = $Xml.SelectSingleNode("//*[local-name()='Data' and @Name='$Name']")
    if ($null -eq $node) {
        $node = $Xml.SelectSingleNode("//*[local-name()='UserData']//*[local-name()='$Name']")
    }
    if ($null -eq $node) { return '' }
    return $node.InnerText
}

# Event data is untrusted: only plain numbers are ever printed.
function Get-SafeNumber([string]$Value) {
    if ($Value -match '^\d{1,10}$') { return $Value }
    return 'other'
}

# Breakdowns return fixed labels or numbers, never raw text from the event.
$ByAccountKind = {
    param($x)
    # S-1-5-21: local or domain account. S-1-12-1: Microsoft Entra account.
    if ((Get-EventField $x 'TargetUserSid') -match '^S-1-(5-21|12-1)-') { 'user account' }
    else { 'Windows internal' }
}
$ByLogonType = { param($x) 'type ' + (Get-SafeNumber (Get-EventField $x 'LogonType')) }
$BySource = {
    param($x)
    $address = Get-EventField $x 'Address'
    if ($address -eq 'LOCAL') { 'local' }
    elseif ($address -eq '') { 'no address' }
    else { 'remote' }
}
$BySetting = { param($x) 'setting ' + (Get-SafeNumber (Get-EventField $x 'SettingType')) }

function New-Check($What, $Log, $Provider, [int[]]$Id, $Field, $Value, $Breakdown) {
    [pscustomobject]@{
        What = $What; Log = $Log; Provider = $Provider; Id = $Id
        Field = $Field; Value = $Value; Breakdown = $Breakdown
    }
}

$checks = @(
    New-Check 'Login: local (type 2)'      $Security $Auditing 4624 'LogonType' '2'  $ByAccountKind
    New-Check 'Login: unlock (type 7)'     $Security $Auditing 4624 'LogonType' '7'  $ByAccountKind
    New-Check 'Login: RDP (type 10)'       $Security $Auditing 4624 'LogonType' '10' $ByAccountKind
    New-Check 'Login: cached (type 11)'    $Security $Auditing 4624 'LogonType' '11' $ByAccountKind
    New-Check 'Failed login'               $Security $Auditing 4625 $null $null $ByLogonType
    New-Check 'Account locked out'         $Security $Auditing 4740
    New-Check 'Account created'            $Security $Auditing 4720
    New-Check 'Account deleted'            $Security $Auditing 4726
    New-Check 'Added to Administrators'    $Security $Auditing 4732 'TargetSid' 'S-1-5-32-544'
    New-Check 'Security log cleared'       $Security 'Microsoft-Windows-Eventlog' 1102
    New-Check 'New service'                'System' 'Service Control Manager' 7045
    New-Check 'Session: logon'             "$Lsm/Operational" $Lsm 21 $null $null $BySource
    New-Check 'Session: disconnect'        "$Lsm/Operational" $Lsm 24 $null $null $BySource
    New-Check 'Session: reconnect'         "$Lsm/Operational" $Lsm 25 $null $null $BySource
    New-Check 'Chrome RD: connected'       'Application' 'chromoting' 1
    New-Check 'Chrome RD: disconnected'    'Application' 'chromoting' 2
    New-Check 'Chrome RD: denied'          'Application' 'chromoting' 3
    New-Check 'Defender: threat detected'  "$Defender/Operational" $Defender 1116
    New-Check 'Defender: protection off'   "$Defender/Operational" $Defender 5001
    New-Check 'Firewall: profile setting'  "$Firewall/Firewall" $Firewall 2003,2082 $null $null $BySetting
    New-Check 'Sleep'                      'System' 'Microsoft-Windows-Kernel-Power' 42
    New-Check 'Shutdown or restart'        'System' 'User32' 1074
)

# Reading one record is the only reliable access test: without permission, a
# filtered query can answer "no events found", which would look like a real zero.
function Get-LogState([string]$Log) {
    $state = [pscustomobject]@{ Status = 'ok'; Oldest = $null }
    try {
        $first = Get-WinEvent -LogName $Log -Oldest -MaxEvents 1
        $state.Oldest = $first.TimeCreated
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $state.Status = 'empty' }
        elseif ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { $state.Status = 'LOG MISSING' }
        else { $state.Status = 'UNREADABLE' }
    }
    try {
        if (-not (Get-WinEvent -ListLog $Log).IsEnabled) { $state.Status = 'LOG DISABLED' }
    }
    catch { Write-Verbose "No configuration access for $Log" }
    return $state
}

function Get-Filter($Check, [int]$LookbackDays) {
    $ids = ($Check.Id | ForEach-Object { "EventID=$_" }) -join ' or '
    $ms = [long]$LookbackDays * 86400000
    $filter = "*[System[Provider[@Name='$($Check.Provider)'] and ($ids) and " +
        "TimeCreated[timediff(@SystemTime) <= $ms]]]"
    if ($Check.Field) {
        $filter += " and *[EventData[Data[@Name='$($Check.Field)']='$($Check.Value)']]"
    }
    return $filter
}

function Format-Time($Time) {
    if ($null -eq $Time) { return '-' }
    return $Time.ToString('yyyy-MM-dd HH:mm')
}

$logs = @{}
foreach ($log in ($checks | ForEach-Object { $_.Log } | Sort-Object -Unique)) {
    $logs[$log] = Get-LogState $log
}

$rows = foreach ($check in $checks) {
    $status = $logs[$check.Log].Status
    $count = '-'
    $latest = $null
    $detail = ''
    if ($status -eq 'empty') { $status = 'none found'; $count = 0 }
    elseif ($status -eq 'ok') {
        try {
            $events = @(Get-WinEvent -LogName $check.Log -FilterXPath (Get-Filter $check $Days))
            $status = 'found'
            $count = $events.Count
            $latest = $events[0].TimeCreated
            if ($check.Breakdown) {
                $labels = foreach ($event in $events) { & $check.Breakdown ([xml]$event.ToXml()) }
                $detail = ($labels | Group-Object | Sort-Object Count -Descending |
                    ForEach-Object { "$($_.Name): $($_.Count)" }) -join ', '
            }
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                $status = 'none found'
                $count = 0
            }
            else {
                $status = 'QUERY FAILED'
                $detail = $_.FullyQualifiedErrorId
            }
        }
    }
    [pscustomobject]@{
        What = $check.What; Id = $check.Id -join '/'; Status = $status
        Count = $count; Latest = Format-Time $latest; Detail = $detail
    }
}

$now = Get-Date
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

"Acessometro event survey: last $Days days, elevated: $elevated"
"Times are local (UTC$($now.ToString('zzz'))). Generated $(Format-Time $now)."
$rows | Format-Table -AutoSize | Out-String -Width 200

'Log coverage'
$logs.GetEnumerator() | Sort-Object Name | ForEach-Object {
    $note = ''
    if ($_.Value.Oldest -and $_.Value.Oldest -gt $now.AddDays(-$Days)) {
        $note = "covers less than $Days days: counts are incomplete"
    }
    [pscustomobject]@{
        Log = $_.Name; Status = $_.Value.Status
        Oldest = Format-Time $_.Value.Oldest; Note = $note
    }
} | Format-Table -AutoSize | Out-String -Width 200

if (@($logs.Values | Where-Object { $_.Status -eq 'UNREADABLE' }).Count -gt 0) {
    'UNREADABLE means unknown, not zero. Run this script in an elevated PowerShell.'
}
