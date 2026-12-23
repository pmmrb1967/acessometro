# 0007 — Windows service

**Status:** accepted on 2026-12-23. The code is ready. Running under the service
account is to be proven when the installer exists.

## Decision

- **`python.exe` hosts the service**, with `python -m acessometro_agent.service`.
  The usual `pythonservice.exe` of `pywin32` needs files copied into the Python
  folder.
- **The service and the `run` command share the same code** (`runner.serve`).
- **Data is in `%ProgramData%\Acessometro`.** The installer creates the folder
  with its permissions. If it is missing, the service stops instead of creating
  one that everybody can read.
- **After an unexpected error the process ends without telling Windows**, which
  counts as a failure and lets Windows start it again. The installer has to set
  that recovery.
- **The log is a file of 1 MB at most, plus 3 old ones**, in UTC. An unexpected
  error is logged with its type and place, never its message, which could quote
  an event.
- **The bot token is encrypted for this PC, not for one account**, because an
  administrator stores it and the service reads it. This replaces that point of
  0005.
- **The file of the token has its own permissions:** full access for
  Administrators, read for the service, nobody else. The owner is Administrators,
  because an owner can always change the permissions. It is created with them, so
  there is no moment when others can read it.

## Consequences

- On this PC only the file permissions protect the token. The encryption helps
  when the file is copied elsewhere.
- `set-telegram`, `test-alert` and sending with `run` need an elevated console.
  A token stored by an earlier version still works for the account that stored it.
- The service must run with a complete Python. The `python.exe` of a virtual
  environment only starts another process, which Windows may not accept as the
  service.
- The service and `run` use different folders by default. Both at the same time
  would send each alert twice.
