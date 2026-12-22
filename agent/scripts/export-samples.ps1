#Requires -Version 5.1
<#
.SYNOPSIS
    Phase 0: saves the XML of recent security events, to build test fixtures.
.DESCRIPTION
    Only reads the event logs. Writes to captures\<time>\ in the repository,
    which Git ignores: the files hold REAL names, IPs and SIDs. Never share or
    commit them. Run it elevated, soon after triggering the events.

    It also writes activity.csv: every event ID seen in any log during the
    period. That shows whether an action, such as a wrong PIN, leaves a trace
    somewhere unexpected.
.PARAMETER Minutes
    How far back to look. Default: 30.
.EXAMPLE
    powershell -NoProfile -File agent\scripts\export-samples.ps1 -Minutes 15
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 1440)]
    [int]$Minutes = 30
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$MaxPerTarget = 50
$Lsm = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
$LogonTypes = (2, 7, 10, 11 | ForEach-Object { "Data[@Name='LogonType']='$_'" }) -join ' or '

# An empty Ids list means every event in that log.
$targets = @(
    @{ Name = 'security-login';  Log = 'Security'; Ids = @(4624); Extra = "*[EventData[$LogonTypes]]" }
    @{ Name = 'security-failed'; Log = 'Security'; Ids = @(4625, 4740); Extra = '' }
    @{ Name = 'chrome-rd';       Log = 'Application'; Ids = @(1, 2, 3, 4, 5); Extra = "*[System[Provider[@Name='chromoting']]]" }
    @{ Name = 'session';         Log = $Lsm; Ids = @(21, 24, 25); Extra = '' }
    @{ Name = 'hello';           Log = 'Microsoft-Windows-HelloForBusiness/Operational'; Ids = @(); Extra = '' }
    @{ Name = 'biometrics';      Log = 'Microsoft-Windows-Biometrics/Operational'; Ids = @(); Extra = '' }
)

# One fixed period for every query, so all results describe the same time.
$end = [DateTime]::UtcNow
$start = $end.AddMinutes(-$Minutes)
$iso = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'"
$period = "TimeCreated[@SystemTime>='$($start.ToString($iso))' and @SystemTime<='$($end.ToString($iso))']"

function Test-NoEvents($ErrorRecord) {
    return $ErrorRecord.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'
}

# Reads one record first: without permission, a filtered query can answer
# "no events found", which would look like a real zero.
function Test-LogReadable([string]$Log) {
    try { $null = Get-WinEvent -LogName $Log -MaxEvents 1; return $true }
    catch { return (Test-NoEvents $_) }
}

$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$folder = Join-Path (Join-Path $root 'captures') $end.ToString("yyyyMMdd'T'HHmmss'Z'")
$null = New-Item -ItemType Directory -Path $folder -Force
$utf8 = New-Object Text.UTF8Encoding($false)

"Period: last $Minutes minutes, until $($end.ToLocalTime().ToString('HH:mm:ss')) local time"
$incomplete = $false
$summary = foreach ($target in $targets) {
    $status = 'none found'
    $saved = 0
    if (-not (Test-LogReadable $target.Log)) {
        $status = 'UNREADABLE'
        $incomplete = $true
    }
    else {
        $conditions = $period
        if ($target.Ids.Count -gt 0) {
            $ids = ($target.Ids | ForEach-Object { "EventID=$_" }) -join ' or '
            $conditions = "($ids) and $period"
        }
        $filter = "*[System[$conditions]]"
        if ($target.Extra) { $filter += " and $($target.Extra)" }
        try {
            $events = @(Get-WinEvent -LogName $target.Log -FilterXPath $filter -MaxEvents $MaxPerTarget)
            foreach ($event in $events) {
                $file = '{0}-{1}-{2}.xml' -f $target.Name, $event.Id, $event.RecordId
                [IO.File]::WriteAllText((Join-Path $folder $file), $event.ToXml(), $utf8)
            }
            $saved = $events.Count
            $status = 'saved'
            if ($saved -eq $MaxPerTarget) { $status = "saved (limit of $MaxPerTarget reached)" }
        }
        catch {
            if (-not (Test-NoEvents $_)) {
                $status = "QUERY FAILED: $($_.FullyQualifiedErrorId)"
                $incomplete = $true
            }
        }
    }
    [pscustomobject]@{ Target = $target.Name; Files = $saved; Status = $status }
}
$summary | Format-Table -AutoSize | Out-String -Width 200

$activity = foreach ($log in (Get-WinEvent -ListLog * -ErrorAction SilentlyContinue)) {
    if (-not $log.IsEnabled -or -not $log.RecordCount) { continue }
    if ("$($log.LogType)" -notin 'Administrative', 'Operational') { continue }
    try { $found = Get-WinEvent -LogName $log.LogName -FilterXPath "*[System[$period]]" }
    catch { continue }
    $found | Group-Object ProviderName, Id | ForEach-Object {
        $times = $_.Group | ForEach-Object { $_.TimeCreated.ToUniversalTime() } | Sort-Object
        [pscustomobject]@{
            Log = $log.LogName; Provider = $_.Group[0].ProviderName; Id = $_.Group[0].Id
            Count = $_.Count
            FirstUtc = @($times)[0].ToString($iso); LastUtc = @($times)[-1].ToString($iso)
        }
    }
}
$activity | Export-Csv (Join-Path $folder 'activity.csv') -NoTypeInformation -Encoding UTF8

"Event IDs seen in all logs: $(@($activity).Count), listed in activity.csv"
"Folder: $folder"
'These files hold real personal data. Do not share or commit them.'
if ($incomplete) {
    'INCOMPLETE: some logs were not read. Run this script in an elevated PowerShell.'
    exit 1
}
