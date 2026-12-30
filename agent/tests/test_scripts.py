"""The installer, as far as it can be tested without an administrator."""

import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("needs Windows", allow_module_level=True)

from acessometro_agent.notifiers.credentials import SERVICE_SID
from acessometro_agent.service import SERVICE_NAME, data_folder

SCRIPTS = Path(__file__).parent.parent / "scripts"
POWERSHELL = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass"]
LOGON, USERS, GROUPS = (
    f"0CCE92{number}-69AE-11D9-BED3-505054503030" for number in ("15", "35", "37")
)


def powershell(code: str) -> str:
    script = (
        "Set-StrictMode -Version 2.0; $ErrorActionPreference = 'Stop';"
        f" . '{SCRIPTS / 'common.ps1'}'; {code}"
    )
    done = subprocess.run(  # noqa: S603
        [*POWERSHELL, "-Command", script], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@pytest.mark.parametrize("name", ["install.ps1", "uninstall.ps1"])
def test_what_if_changes_nothing(name: str) -> None:
    done = subprocess.run(  # noqa: S603
        [*POWERSHELL, "-File", str(SCRIPTS / name), "-WhatIf"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert "would: " in done.stdout
    assert done.stdout.strip().endswith("Nothing was changed.")


def test_the_names_match_the_agent() -> None:
    out = powershell("$ServiceName; $ServiceSid; $DataDir")
    assert out.splitlines() == [SERVICE_NAME, SERVICE_SID, str(data_folder())]


def test_the_quotes_reach_sc_exe() -> None:
    code = (
        r"""$run = '\"C:\Program Files\x\python.exe\" -I -m y';"""
        f" & '{sys.executable}' -c 'import sys; print(sys.argv[1:])' 'binPath=' $run"
    )
    assert powershell(code) == str(["binPath=", r'"C:\Program Files\x\python.exe" -I -m y'])


# Audit policy


def policy(logon: int, users: int, groups: int) -> str:
    rows = ["Nome,Destino,Subcategoria,GUID,Inclusao,Exclusao,Valor"]
    for guid, value in ((LOGON, logon), (USERS, users), (GROUPS, groups)):
        rows.append(f'TEST-PC,Sistema,"a, b",{{{guid}}},texto,,{value}')
    # The policy of a single user comes after and does not count.
    rows.append(f"TEST-PC,S-1-5-21-1-2-3-1001,x,{{{LOGON}}},texto,,3")
    return ",".join(f"'{row}'" for row in rows)


@pytest.mark.parametrize(
    ("current", "missing"),
    [
        ((3, 1, 1), []),
        ((3, 3, 3), []),
        ((1, 1, 1), [f"{LOGON}=2"]),
        ((0, 2, 4), [f"{LOGON}=3", f"{USERS}=1", f"{GROUPS}=1"]),
    ],
)
def test_finds_only_the_missing_audit(current: tuple[int, int, int], missing: list[str]) -> None:
    out = powershell(
        f'$m = Get-MissingAudit @({policy(*current)}); $m.Keys | % {{ "$_=$($m[$_])" }}'
    )
    assert out.splitlines() == missing


def test_an_unreadable_audit_policy_is_an_error() -> None:
    out = powershell("try { Get-MissingAudit @('a', 'b') } catch { \"$_\" }")
    assert "could not be read" in out


def test_undoes_exactly_what_was_turned_on(tmp_path: Path) -> None:
    record = tmp_path / "audit.json"
    out = powershell(
        f"Add-AuditRecord '{record}' @{{ '{LOGON}' = 1 }};"
        # A second installation must not forget the first.
        f"Add-AuditRecord '{record}' @{{ '{LOGON}' = 2; '{USERS}' = 1 }};"
        f"$r = Read-AuditRecord '{record}';"
        "$r.Keys | sort | % { \"$(Get-AuditArguments $_ $r[$_] 'disable')\" }"
    )
    assert out.splitlines() == [
        f"/set /subcategory:{{{LOGON}}} /success:disable /failure:disable",
        f"/set /subcategory:{{{USERS}}} /success:disable",
    ]


# Files


def test_deletes_a_folder_without_following_links(tmp_path: Path) -> None:
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "file.txt").touch()
    folder = tmp_path / "with space"
    folder.mkdir()
    powershell(
        f"New-Item -ItemType Junction -Path '{folder / 'link'}' -Target '{kept}' | Out-Null;"
        f"New-Item -ItemType Junction -Path '{folder / 'broken'}' -Target '{kept}' | Out-Null;"
        f"Remove-Folder '{folder}'; Remove-Folder '{folder}'"
    )
    assert not folder.exists()
    assert (kept / "file.txt").exists()


# Uninstall


def uninstall(folder: Path, stubs: str = "") -> subprocess.CompletedProcess[str]:
    """Runs the real script beside a common.ps1 whose functions only say what they do."""
    fakes = f"""
$ServiceSid = 'S-1-5-80-1-2-3-4-5'
$ProgramDir = '{folder / "program"}'
$DataDir = '{folder / "data"}'
$AuditRecord = '{folder / "none.json"}'
function Test-Elevated {{ $true }}
function Get-AgentService {{ $true }}
function Stop-AgentService {{ Write-Host 'CALL stop' }}
function Invoke-Native($Program, $Arguments) {{ Write-Host "CALL $Program $($Arguments[0])" }}
function Remove-LocalGroupMember($SID, $Member) {{ Write-Host 'CALL group' }}
function Remove-ServiceProfile {{ Write-Host 'CALL profile' }}
function Remove-Folder($Path) {{ Write-Host "CALL folder $(Split-Path -Leaf $Path)" }}
{stubs}
"""
    common = (SCRIPTS / "common.ps1").read_text(encoding="utf-8")
    (folder / "common.ps1").write_text(common + fakes, encoding="utf-8")
    script = folder / "uninstall.ps1"
    script.write_bytes((SCRIPTS / "uninstall.ps1").read_bytes())
    return subprocess.run(  # noqa: S603
        [*POWERSHELL, "-File", str(script)], capture_output=True, text=True, timeout=60
    )


def calls(done: subprocess.CompletedProcess[str]) -> list[str]:
    return [line[5:] for line in done.stdout.splitlines() if line.startswith("CALL ")]


def test_leaves_the_group_while_the_service_still_exists(tmp_path: Path) -> None:
    # Windows may not recognise the account once its service is gone.
    done = uninstall(tmp_path)
    assert done.returncode == 0, done.stderr
    assert calls(done) == ["stop", "group", "sc.exe delete", "profile", "folder program"]


def test_can_run_again_after_the_service_is_gone(tmp_path: Path) -> None:
    done = uninstall(tmp_path, "function Get-AgentService { }")
    assert done.returncode == 0, done.stderr
    assert calls(done) == ["group", "profile", "folder program"]


def remove_profile(find: str, remove: str) -> list[str]:
    return powershell(
        "function Start-Sleep { }; $script:tries = 0;"
        f"function Get-CimInstance($ClassName, $Filter) {{ {find} }};"
        f"function Remove-CimInstance($InputObject) {{ $script:tries++; {remove} }};"
        'Remove-ServiceProfile 3>&1 | % { "$_" }; "tries $script:tries"'
    ).splitlines()


def test_deletes_only_the_profile_of_the_service() -> None:
    out = remove_profile('Write-Host "$ClassName $Filter"; "found"', 'Write-Host "$InputObject"')
    assert out == [f"Win32_UserProfile SID='{SERVICE_SID}'", "found", "tries 1"]


def test_a_missing_profile_is_not_an_error() -> None:
    assert remove_profile("", "") == ["tries 0"]


def test_waits_for_windows_to_release_the_profile() -> None:
    assert remove_profile("'found'", "if ($script:tries -lt 3) { throw 'in use' }") == ["tries 3"]


def test_a_profile_that_stays_in_use_is_only_a_warning() -> None:
    out = remove_profile("'found'", "throw 'in use'")
    assert out[-1] == "tries 10"
    assert "in use" in out[0]
    assert "Restart the PC and run this script again" in out[0]


# Permissions


def unsafe(folder: Path, others: str, readers: str = "") -> list[str]:
    return powershell(
        "$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
        f"Get-UnsafeAccess '{folder}' @($me, $AdministratorsSid, 'S-1-5-18'{others}) @({readers})"
    ).splitlines()


def test_finds_a_file_that_others_can_change(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    file = tmp_path / "sub" / "file.txt"
    file.touch()
    assert unsafe(tmp_path, "") == []

    icacls = ["icacls.exe", str(file), "/grant"]
    subprocess.run([*icacls, "*S-1-5-32-545:(R)"], check=True, capture_output=True)  # noqa: S603
    assert unsafe(tmp_path, "") == []
    # Reading is also too much in the data folder.
    assert unsafe(tmp_path, "", "$ServiceSid") == [f"{file}: access for S-1-5-32-545"]

    subprocess.run([*icacls, "*S-1-5-32-545:(M)"], check=True, capture_output=True)  # noqa: S603
    assert unsafe(tmp_path, "") == [f"{file}: write access for S-1-5-32-545"]


def test_the_data_folder_lets_in_only_the_service_and_administrators(tmp_path: Path) -> None:
    folder = tmp_path / "data"
    # Without the owner, which needs an administrator.
    out = powershell(
        f"New-DataFolder '{folder}' ($DataAccess -replace '^O:[^:]+D:', 'D:');"
        f"(Get-Item '{folder}').GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access')"
    )
    assert out == f"D:P(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{SERVICE_SID})"


def test_a_folder_that_was_already_there_is_noticed(tmp_path: Path) -> None:
    # CreateDirectory keeps the permissions of a folder that exists.
    out = powershell(
        f"New-DataFolder '{tmp_path}' ($DataAccess -replace '^O:[^:]+D:', 'D:');"
        f"@(Get-UnsafeAccess '{tmp_path}' @($AdministratorsSid, $ServiceSid) @($ServiceSid)).Count"
    )
    assert int(out) > 0
