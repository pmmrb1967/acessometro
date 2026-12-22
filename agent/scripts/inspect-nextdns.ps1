#Requires -Version 5.1
<#
.SYNOPSIS
    Phase 0: finds which NextDNS field separates security blocks from ad blocks.
.DESCRIPTION
    Read-only: sends four GET requests to api.nextdns.io. Asks for the profile
    ID and the API key, and never prints or stores them. Prints reason IDs,
    counts, setting names and field names only: no domains, IP addresses or device names.
.PARAMETER Days
    How many days to look back. Default: 30.
.EXAMPLE
    powershell -NoProfile -File agent\scripts\inspect-nextdns.ps1
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$Days = 30
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Read-Hidden([string]$Prompt) {
    $secure = Read-Host $Prompt -AsSecureString
    return (New-Object Net.NetworkCredential("", $secure)).Password
}

$profileId = Read-Hidden "NextDNS profile ID (hidden)"
if ($profileId -notmatch '^[A-Za-z0-9]{1,20}$') { throw 'Invalid profile ID.' }
$headers = @{ "X-Api-Key" = Read-Hidden "NextDNS API key (hidden)" }

function Invoke-NextDns([string]$Path) {
    try {
        # No redirects: the key must never reach another host.
        $response = Invoke-RestMethod -Uri "https://api.nextdns.io/profiles/$profileId/$Path" `
            -Headers $headers -MaximumRedirection 0 -TimeoutSec 30
    }
    catch {
        $code = 'no response'
        if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
            $code = "HTTP $([int]$_.Exception.Response.StatusCode)"
        }
        throw "NextDNS request failed ($code). 403 means a wrong key, 404 a wrong profile ID."
    }
    if (-not $response.PSObject.Properties['data']) { throw 'NextDNS answered without data.' }
    return $response
}

# Reason IDs come from outside: print only the expected characters.
function Get-SafeId([string]$Id) {
    if ($Id -match '^[A-Za-z0-9:._-]{1,80}$') { return $Id }
    return '(unexpected format)'
}

try {
    $totals = @((Invoke-NextDns "analytics/status?from=-${Days}d").data)
    $security = (Invoke-NextDns "security").data
    $reasons = @((Invoke-NextDns "analytics/reasons?from=-${Days}d&limit=100").data)
    $logs = @((Invoke-NextDns "logs?from=-${Days}d&status=blocked&limit=1000").data)
}
finally {
    $headers.Clear()
}

"Queries in the last $Days days, by status"
$totals | ForEach-Object {
    [pscustomobject]@{ Status = Get-SafeId $_.status; Queries = [long]$_.queries }
} | Format-Table -AutoSize | Out-String -Width 120

'Security settings'
$settings = @($security.PSObject.Properties | Where-Object { $_.Value -is [bool] })
"On:  " + (($settings | Where-Object { $_.Value } | ForEach-Object { Get-SafeId $_.Name }) -join ', ')
"Off: " + (($settings | Where-Object { -not $_.Value } | ForEach-Object { Get-SafeId $_.Name }) -join ', ')
''

"Reasons in the last $Days days (a query can have several)"
$reasons | ForEach-Object {
    [pscustomobject]@{ Reason = Get-SafeId $_.id; Queries = [long]$_.queries }
} | Format-Table -AutoSize | Out-String -Width 120

"Blocked queries read from the log: $($logs.Count) (limit 1000)"
if ($logs.Count -gt 0) {
    'Reasons as they appear in the log'
    $logs | ForEach-Object {
        $ids = @($_.reasons | ForEach-Object { Get-SafeId $_.id } | Sort-Object)
        if ($ids.Count -eq 0) { '(none)' } else { $ids -join ' + ' }
    } | Group-Object | Sort-Object Count -Descending |
        Select-Object Count, Name | Format-Table -AutoSize | Out-String -Width 200

    'Fields present in the log entries'
    ($logs | ForEach-Object { $_.PSObject.Properties.Name } | Sort-Object -Unique) -join ', '
}
