# Shared by install.ps1 and uninstall.ps1. Only defines names: it changes nothing by itself.

$ServiceName = 'Acessometro'
$ServiceAccount = "NT SERVICE\$ServiceName"
# Windows derives it from the name of the service. See it with: sc.exe showsid Acessometro
$ServiceSid = 'S-1-5-80-2424373317-869009065-3565314338-712012911-3794911830'
$AdministratorsSid = 'S-1-5-32-544'
$EventLogReadersSid = 'S-1-5-32-573'

# Not from environment variables, which the user can change.
$ProgramDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $ServiceName
$DataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $ServiceName
$AuditRecord = Join-Path $DataDir 'audit-changes.json'

# From docs/decisions/0001-validated-events.md. 1 = success, 2 = failure, 3 = both.
$NeededAudit = [ordered]@{
    '0CCE9215-69AE-11D9-BED3-505054503030' = 3  # Logon
    '0CCE9235-69AE-11D9-BED3-505054503030' = 1  # User Account Management
    '0CCE9237-69AE-11D9-BED3-505054503030' = 1  # Security Group Management
}

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Runs a step, or only says what it would do when $WhatIfPreference is on.
function Invoke-Step([string]$Description, [scriptblock]$Action) {
    if ($WhatIfPreference) {
        Write-Host "  would: $Description"
        return
    }
    Write-Host "  $Description"
    & $Action
}

function Invoke-Native([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path -Leaf $Program) $($Arguments[0]) failed with code $LASTEXITCODE"
    }
}

function Get-AgentService {
    return Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
}

function Stop-AgentService {
    Stop-Service -Name $ServiceName
    (Get-Service -Name $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(40))
}

# Windows creates a profile for the account of the service, and keeps it when the service is
# deleted. It takes a moment to release it after the service stops. The agent stores nothing
# there, so a profile that cannot be deleted must not stop the rest.
function Remove-ServiceProfile {
    foreach ($try in 1..10) {
        try {
            $found = Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$ServiceSid'"
            if ($found) { Remove-CimInstance -InputObject $found }
            return
        }
        catch { $problem = $_ }
        Start-Sleep -Seconds 2
    }
    # Seen on a real PC: Windows kept it loaded until a restart, with no process using the account.
    Write-Warning ("The profile of the service was not deleted: $problem " +
        'Restart the PC and run this script again to delete it. ' +
        'If you are going to install the agent again, ignore this.')
}

# "rd" removes a link without following it. Remove-Item in PowerShell 5.1 may follow it,
# and .NET fails on the links that uv creates.
function Remove-Folder([string]$Path) {
    if (-not [IO.Directory]::Exists($Path)) { return }
    & cmd.exe /d /c rd /s /q $Path
    # "rd" reports success even when something is left.
    if ([IO.Directory]::Exists($Path)) { throw "could not delete $Path" }
}

# --- Audit policy ---

# Reads the file of "auditpol /backup". Its columns and numbers do not change with the
# language of Windows, unlike the text of "auditpol /get".
function Get-MissingAudit([string[]]$Lines) {
    $names = 'Machine', 'Target', 'Name', 'Guid', 'Inclusion', 'Exclusion', 'Value'
    $rows = @($Lines | Select-Object -Skip 1 | ConvertFrom-Csv -Header $names)
    $missing = [ordered]@{}
    foreach ($guid in $NeededAudit.Keys) {
        # The policy of the PC comes first. Rows for single users may follow.
        $row = $rows | Where-Object { "$($_.Guid)".Trim('{', '}') -eq $guid } | Select-Object -First 1
        if ($null -eq $row -or "$($row.Value)" -notmatch '^[0-4]$') {
            throw "the audit policy of $guid could not be read"
        }
        $lacking = $NeededAudit[$guid] -band (-bnot ([int]$row.Value -band 3))
        if ($lacking -ne 0) { $missing[$guid] = $lacking }
    }
    return $missing
}

function Read-AuditPolicy {
    $file = Join-Path ([IO.Path]::GetTempPath()) "$([Guid]::NewGuid()).csv"
    try {
        & auditpol.exe /backup "/file:$file" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol failed with code $LASTEXITCODE" }
        return Get-Content -LiteralPath $file
    }
    finally {
        # Not Remove-Item, which does nothing with -WhatIf.
        [IO.File]::Delete($file)
    }
}

# Bits: 1 = success, 2 = failure. State: enable or disable.
function Get-AuditArguments([string]$Guid, [int]$Bits, [string]$State) {
    $arguments = @('/set', "/subcategory:{$Guid}")
    if ($Bits -band 1) { $arguments += "/success:$State" }
    if ($Bits -band 2) { $arguments += "/failure:$State" }
    return $arguments
}

# What this installer turned on, so that uninstalling turns off that and nothing else.
function Read-AuditRecord([string]$Path) {
    $record = @{}
    if (Test-Path -LiteralPath $Path) {
        $saved = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        foreach ($item in $saved.PSObject.Properties) {
            if (-not $NeededAudit.Contains($item.Name) -or $item.Value -notin 1, 2, 3) {
                throw "$Path is damaged"
            }
            $record[$item.Name] = [int]$item.Value
        }
    }
    return $record
}

function Add-AuditRecord([string]$Path, $Changes) {
    $record = Read-AuditRecord $Path
    foreach ($guid in $Changes.Keys) {
        $record[$guid] = [int]$record[$guid] -bor $Changes[$guid]
    }
    ConvertTo-Json $record | Set-Content -LiteralPath $Path -Encoding UTF8
}

# --- Permissions ---

# Write, append, delete, change permissions or owner, and the generic forms of them.
$WriteAccess = 0x500D0156

# Files that somebody outside $Writers can change, or $Readers (if given) lists all who
# may have any access. Returns text to show, or nothing if all is well.
function Get-UnsafeAccess([string]$Root, [string[]]$Writers, [string[]]$Readers) {
    $sidType = [Security.Principal.SecurityIdentifier]
    $items = @(Get-Item -LiteralPath $Root -Force) +
        @(Get-ChildItem -LiteralPath $Root -Recurse -Force)
    foreach ($item in $items) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            "$($item.FullName): is a link"
            continue
        }
        $acl = $item.GetAccessControl('Access, Owner')
        $owner = $acl.GetOwner($sidType).Value
        if ($owner -notin $Writers) { "$($item.FullName): owner $owner" }
        foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
            $sid = $rule.IdentityReference.Value
            if ($rule.AccessControlType -ne 'Allow' -or $sid -in $Writers) { continue }
            # "Creator owner" and "owner rights" mean the owner, which was checked above.
            if ($sid -in 'S-1-3-0', 'S-1-3-4') { continue }
            if ($Readers) {
                if ($sid -notin $Readers) { "$($item.FullName): access for $sid" }
            }
            elseif ([int]$rule.FileSystemRights -band $WriteAccess) {
                "$($item.FullName): write access for $sid"
            }
        }
    }
}

function Assert-Safe([string[]]$Problems) {
    if ($Problems) {
        $Problems | Select-Object -First 10 | ForEach-Object { Write-Host "    $_" }
        throw "$(@($Problems).Count) unsafe permissions"
    }
}

# Administrators manage it and the service writes in it. Nobody else has access.
$DataAccess = "O:${AdministratorsSid}D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$ServiceSid)"

function New-DataFolder([string]$Path, [string]$Access) {
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($Access)
    # Created with its permissions, so there is no moment when others can enter.
    [IO.Directory]::CreateDirectory($Path, $security) | Out-Null
}

# --- Program ---

# A complete Python of its own with the agent inside. Everything is downloaded again and
# copied: files linked to the cache of uv could be changed by programs of the user.
function New-Runtime([string]$Folder, [string]$Source, [string]$Uv) {
    $work = Join-Path $Folder 'work'
    [IO.Directory]::CreateDirectory($work) | Out-Null
    $saved = $env:TEMP, $env:TMP
    $env:TEMP = $env:TMP = $work
    try {
        $common = '--no-cache', '--no-config', '--quiet'
        $version = (Get-Content -LiteralPath (Join-Path $Source '.python-version') -TotalCount 1).Trim()
        Invoke-Native $Uv (@('python', 'install', $version, '--install-dir', "$work\python",
                '--no-bin', '--no-registry') + $common)
        $found = @(Get-ChildItem -LiteralPath "$work\python" -Directory -Filter 'cpython-*' |
                Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
        if ($found.Count -ne 1) { throw 'Python was not installed as expected' }
        $python = Join-Path $Folder 'python'
        [IO.Directory]::Move($found[0].FullName, $python)

        $requirements = Join-Path $work 'requirements.txt'
        Invoke-Native $Uv (@('export', '--project', $Source, '--frozen', '--no-dev',
                '--no-emit-project', '--output-file', $requirements) + $common)
        $install = @('pip', 'install', '--python', "$python\python.exe",
            '--break-system-packages', '--link-mode', 'copy', '--compile-bytecode') + $common
        Invoke-Native $Uv ($install + @('--require-hashes', '--requirements', $requirements))
        Invoke-Native $Uv ($install + @('--no-deps', $Source))
        Invoke-Native "$python\python.exe" @('-I', '-c', 'import acessometro_agent.service')
    }
    finally {
        $env:TEMP, $env:TMP = $saved
        Remove-Folder $work
    }
}
