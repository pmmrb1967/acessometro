#Requires -Version 5.1
<#
.SYNOPSIS
    Installs the agent as a Windows service, or updates it.
.DESCRIPTION
    Run it in an elevated PowerShell. It can be run again: it keeps the data and the token.
    With -WhatIf it shows what it would do and changes nothing.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\install.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$source = Split-Path -Parent $PSScriptRoot
$elevated = Test-Elevated
if (-not $elevated -and -not $WhatIfPreference) { throw 'Run this in an elevated PowerShell.' }
if (-not [Environment]::Is64BitProcess) { throw 'Run this in 64-bit PowerShell.' }
$uv = (Get-Command uv.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source

$service = Get-AgentService
$command = Join-Path $ProgramDir 'acessometro-agent.cmd'
$python = Join-Path $ProgramDir 'python'
$new = Join-Path $ProgramDir 'new'

if (Get-Process -Name 'acessometro-agent' -ErrorAction SilentlyContinue) {
    $message = 'The agent is running in a console. Stop it with Ctrl+C, or each alert arrives twice.'
    if (-not $WhatIfPreference) { throw $message }
    Write-Warning $message
}
if ((Test-Path -LiteralPath $ProgramDir) -and -not (Test-Path -LiteralPath $new) -and
    -not (Test-Path -LiteralPath $command)) {
    throw "$ProgramDir exists and was not created by this installer."
}

Write-Host 'Program'
Invoke-Step "build the agent with its own Python in $new" {
    Remove-Folder $new
    New-Runtime $new $source $uv
}
if ($service) { Invoke-Step 'stop the service' { Stop-AgentService } }
Invoke-Step "put it in $python and allow only administrators to change it" {
    Remove-Folder $python
    [IO.Directory]::Move((Join-Path $new 'python'), $python)
    # -u: the link to connect the bot must appear at once, not when the command ends.
    $lines = '@echo off', ('"%~dp0python\python.exe" -I -u -m acessometro_agent %* --data "' + $DataDir + '"')
    Set-Content -LiteralPath $command -Value $lines -Encoding Ascii
    # Last: this folder tells a later run that a failed installation was ours.
    Remove-Folder $new
    Invoke-Native 'icacls.exe' @($ProgramDir, '/reset', '/T', '/Q')
    Invoke-Native 'icacls.exe' @($ProgramDir, '/setowner', "*$AdministratorsSid", '/T', '/Q')
    # Also trusted: SYSTEM and TrustedInstaller, which own Windows itself.
    $trusted = $AdministratorsSid, 'S-1-5-18',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    Assert-Safe (Get-UnsafeAccess $ProgramDir $trusted)
}

Write-Host 'Data'
Invoke-Step "create $DataDir for the service and administrators only" {
    New-DataFolder $DataDir $DataAccess
    # Any user can create folders there. One that was waiting for us is not trusted.
    Assert-Safe (Get-UnsafeAccess $DataDir @($AdministratorsSid, $ServiceSid) @($ServiceSid))
}

Write-Host 'Service'
$account = $ServiceAccount
if (-not $service) {
    Invoke-Step "create the service $ServiceName, which runs as $account and starts with the PC" {
        # The \" are for sc.exe: the path has a space and must keep its quotes.
        $run = '\"' + $python + '\python.exe\" -I -m acessometro_agent.service'
        Invoke-Native 'sc.exe' @('create', $ServiceName, 'binPath=', $run, 'obj=', $account,
            'start=', 'auto', 'DisplayName=', 'Acessometro security agent')
    }
}
Invoke-Step 'start it again after a failure, and remove the privileges it does not need' {
    Invoke-Native 'sc.exe' @('failure', $ServiceName, 'reset=', '86400', 'actions=',
        'restart/5000/restart/60000/restart/60000')
    Invoke-Native 'sc.exe' @('privs', $ServiceName, 'SeChangeNotifyPrivilege')
    Invoke-Native 'sc.exe' @('description', $ServiceName,
        'Detects access and sensitive changes on this PC and sends alerts.')
}
Invoke-Step 'allow it to read the event logs (group Event Log Readers)' {
    try { Add-LocalGroupMember -SID $EventLogReadersSid -Member $account }
    catch [Microsoft.PowerShell.Commands.MemberExistsException] { Write-Host '    already allowed' }
}

Write-Host 'Audit policy'
if (-not $elevated) {
    Write-Host '  cannot be checked without an elevated PowerShell'
}
else {
    $missing = Get-MissingAudit (Read-AuditPolicy)
    if ($missing.Count -eq 0) { Write-Host '  nothing to change' }
    else {
        foreach ($guid in $missing.Keys) {
            $arguments = Get-AuditArguments $guid $missing[$guid] 'enable'
            Invoke-Step "auditpol $arguments" {
                # Recorded first: a change must never be left without its record.
                Add-AuditRecord $AuditRecord @{ $guid = $missing[$guid] }
                Invoke-Native 'auditpol.exe' $arguments
            }
        }
    }
}

Write-Host 'Telegram'
if ($elevated -and (Test-Path -LiteralPath (Join-Path $DataDir 'telegram.bin'))) {
    Write-Host '  the stored token is kept'
}
else {
    Invoke-Step 'ask for the bot token and store it encrypted' {
        & $command set-telegram | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Not connected. Later: & '$command' set-telegram ; Restart-Service $ServiceName"
        }
    }
}

Write-Host 'Start'
Invoke-Step 'start the service and check that it reads the 6 event logs' {
    Start-Service -Name $ServiceName
    $deadline = (Get-Date).AddSeconds(40)
    do {
        Start-Sleep -Seconds 2
        $text = @(& $command recent --limit 1)
        $good = @($text | Where-Object { $_ -match '^  \S.*: ok, last read ' }).Count
    } while ($good -lt 6 -and (Get-Date) -lt $deadline)
    $text | Out-Host
    if ($good -lt 6) { throw "Only $good of 6 logs are being read. See $DataDir\agent.log" }
    Assert-Safe (Get-UnsafeAccess $DataDir @($AdministratorsSid, $ServiceSid) @($ServiceSid))
}
Invoke-Step 'send a test message to Telegram' {
    & $command test-alert | Out-Host
    if ($LASTEXITCODE -ne 0) { Write-Warning 'The test message was not sent.' }
}

if ($WhatIfPreference) { Write-Host 'Nothing was changed.' }
else { Write-Host "Done. The service is $((Get-AgentService).Status)." }
