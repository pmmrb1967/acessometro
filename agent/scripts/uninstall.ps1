#Requires -Version 5.1
<#
.SYNOPSIS
    Removes the agent and undoes what install.ps1 changed.
.DESCRIPTION
    Run it in an elevated PowerShell. The data (events, alerts and the bot token) stays
    unless -RemoveData is given. With -WhatIf it shows what it would do and changes nothing.
.PARAMETER RemoveData
    Also delete the data. This cannot be undone.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\uninstall.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$RemoveData)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$elevated = Test-Elevated
if (-not $elevated -and -not $WhatIfPreference) { throw 'Run this in an elevated PowerShell.' }

Write-Host 'Service'
$service = Get-AgentService
if ($service) { Invoke-Step 'stop the service' { Stop-AgentService } }
else { Write-Host '  not installed' }
# Before deleting the service: Windows may not recognise its account afterwards.
Invoke-Step 'remove it from the group Event Log Readers' {
    try { Remove-LocalGroupMember -SID $EventLogReadersSid -Member $ServiceSid }
    catch [Microsoft.PowerShell.Commands.MemberNotFoundException] { Write-Host '    not a member' }
}
if ($service) {
    Invoke-Step 'delete the service' { Invoke-Native 'sc.exe' @('delete', $ServiceName) }
}
Invoke-Step 'delete the profile that Windows created for it' { Remove-ServiceProfile }

Write-Host 'Audit policy'
if (-not $elevated) {
    Write-Host '  cannot be checked without an elevated PowerShell'
}
else {
    $record = Read-AuditRecord $AuditRecord
    if ($record.Count -eq 0) { Write-Host '  nothing to undo' }
    else {
        foreach ($guid in @($record.Keys)) {
            $arguments = Get-AuditArguments $guid $record[$guid] 'disable'
            Invoke-Step "auditpol $arguments" { Invoke-Native 'auditpol.exe' $arguments }
        }
        Invoke-Step 'delete the record of those changes' {
            Remove-Item -LiteralPath $AuditRecord
        }
    }
}

Write-Host 'Files'
Invoke-Step "delete $ProgramDir" { Remove-Folder $ProgramDir }
if ($RemoveData) {
    Invoke-Step "delete $DataDir with the events, alerts and bot token" { Remove-Folder $DataDir }
}
else { Write-Host "  the data in $DataDir is kept. Delete it with -RemoveData" }

if ($WhatIfPreference) { Write-Host 'Nothing was changed.' } else { Write-Host 'Done.' }
