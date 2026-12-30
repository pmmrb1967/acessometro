# 0008 — Installer

**Status:** accepted on 2026-12-23. First installed the same day.

## Decision

- **Two PowerShell scripts**, `install.ps1` and `uninstall.ps1`. With `-WhatIf`
  they show what they would do and change nothing. Running the installer again
  updates the program and keeps the data and the token.
- **The program has a Python of its own** in `Program Files\Acessometro`. The
  Python of the user is in a folder that any program of the user can change.
- **Everything is downloaded again and copied**, with the hashes of `uv.lock` for
  the libraries. By default `uv` links files to its cache, and the user could
  then change the installed program through the cache.
- **The permissions are checked file by file** after installing. The installer
  stops if anybody but administrators can change the program, or if anybody but
  the service and administrators has access to the data.
- **A data folder that already exists is not trusted**, because any user can
  create folders in `ProgramData`. It must pass the same check.
- **The service has one privilege** (`SeChangeNotifyPrivilege`) and is in the
  group Event Log Readers. By default services can also impersonate other
  accounts, a known way to become SYSTEM.
- **Audit policy:** read with `auditpol /backup`, whose numbers do not change with
  the language. Only what is missing is turned on, and it is recorded so that
  uninstalling turns off that and nothing else.
- **The data stays after uninstalling**, unless `-RemoveData` is given.
- **Uninstalling also deletes the profile** that Windows creates for the account of
  the service. The agent stores nothing there, so a failure is only a warning.
  Windows may keep it in use until a restart, so the warning asks for one.

## Consequences

- Installing needs the internet and about 100 MB.
- The installer trusts this repository and `uv.exe`, which the user can change.
  Malware that is already running as the user could use an installation to
  become administrator. Review `git status` before installing.
- The scripts are tested without an administrator. Creating the service, the
  group and the audit changes are only tested by installing.

## Check after installing

On 2026-12-23 the service ran as `NT SERVICE\Acessometro` with one privilege, read
the 6 logs and listened on no port. A console that was not elevated could not
change the program, nor list or read the data. The audit policy needed no change.

On 2026-12-30 `uninstall.ps1` ran for real. It removed the service, its group
membership and the program, and kept the data. The profile stayed: Windows still had
its registry loaded minutes later, with no process of that account. What held it is
unknown. After a restart it was deleted at once. Installing again kept the token, read
the 6 logs and sent the test message.

Turning auditing on and off has not run for real, because this PC did not need it.
