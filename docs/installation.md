# Installing the agent

The agent is a Windows service. It reads the Windows event logs, detects access
and sensitive changes, and sends alerts to your Telegram. It opens no ports.

You need:

- Windows 11, and an account that can run PowerShell **as administrator**
- [uv](https://docs.astral.sh/uv/getting-started/installation/) and Git
- A Telegram account
- Internet and about 100 MB of disk

## 1. Create the Telegram bot

1. In Telegram, open [@BotFather](https://t.me/BotFather) and send `/newbot`.
2. Choose a name, then a user name that ends in `bot`.
3. BotFather answers with a **token**. Copy it when the installer asks for it.

The token controls the bot. Do not put it in a file, a chat or a command line. If
others may have seen it, send `/revoke` to BotFather and follow
[Change the bot or the token](#change-the-bot-or-the-token).

You do not need to look for the `chat_id`. The installer gives you a link, and
finds the chat when you press **Start** there.

## 2. Install

The installer runs the files of this folder as administrator. First check that
`git status` shows no changes that you do not recognise.

Open PowerShell **as administrator** in the folder of the project. See what the
installer would do. This changes nothing:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\install.ps1 -WhatIf
```

Then install:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\install.ps1
```

1. Building the program takes about half a minute and shows nothing.
2. At `Bot token`, paste with **one right-click** and press Enter. The text stays
   hidden.
3. Open the link that appears and press **Start** in Telegram. You have 3 minutes.
4. A test message arrives, and the last line says `The service is Running`.

Then clear the token from the clipboard history (Win+V).

| What | Where | Who has access |
|---|---|---|
| Program, with its own Python | `C:\Program Files\Acessometro` | Everybody reads, administrators change |
| Events, alerts, token, log | `C:\ProgramData\Acessometro` | The service and administrators |

The installer also adds the service to the group Event Log Readers. It turns on
the auditing of logins and account changes only if it was off.

## 3. Check that it works

As administrator:

```powershell
& "C:\Program Files\Acessometro\acessometro-agent.cmd" recent
```

The 6 logs must say `ok` and `last read` a few seconds ago.

For a real alert, create and delete a disabled account. One "New account" message
must arrive in less than a minute:

```powershell
New-LocalUser -Name "test-account" -NoPassword -Disabled
Start-Sleep 15
Remove-LocalUser -Name "test-account"
```

Every day at 09:00 a summary arrives. If the PC is off or asleep at that time, it
arrives when the PC is back. **A day without a summary means that something is
wrong.** After a restart it can count one login too many, because Windows may sign
in by itself before you unlock the PC.

## Change something

All these commands need PowerShell as administrator.

### Update the program

Get the new version of the project and run `install.ps1` again. It keeps the data
and the token. Events that happen during the update are read afterwards.

### Change the bot or the token

```powershell
& "C:\Program Files\Acessometro\acessometro-agent.cmd" set-telegram
Restart-Service Acessometro
& "C:\Program Files\Acessometro\acessometro-agent.cmd" test-alert
```

### Change the limits of the rules

```powershell
Copy-Item agent\config.example.toml C:\ProgramData\Acessometro\config.toml
notepad C:\ProgramData\Acessometro\config.toml
Restart-Service Acessometro
```

With a mistake in the file the service does not run. Check with `recent` that the
logs are still being read.

### Stop it for a while

`Stop-Service Acessometro`, and later `Start-Service Acessometro`. When it starts
it reads what happened meanwhile, and marks those alerts as late.

## Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\uninstall.ps1 -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\uninstall.ps1
```

This removes the service, the profile that Windows created for it and the program,
and turns off the auditing that the installer turned on. The data stays. To delete it too, which cannot be undone, add
`-RemoveData`.

If it warns that the profile was not deleted, Windows is still using it. Restart the PC
and run the script again. If you are going to install the agent again, ignore the warning.

To delete the bot, send `/deletebot` to BotFather.

## Problems

First look at the end of the log. It holds no names or addresses, and its times
are in UTC:

```powershell
Get-Service Acessometro
Get-Content C:\ProgramData\Acessometro\agent.log -Tail 20
```

| What you see | What to do |
|---|---|
| The installer stops with an error | Correct the cause and run it again. It continues safely |
| `The agent is running in a console` | Stop the other agent with Ctrl+C. Two agents send each alert twice |
| `unsafe permissions` | Somebody else can change the files it lists. Do not use the installation before finding out why |
| `Telegram: rejected (401)` | The token is wrong or was revoked. Store the new one |
| `Telegram: rejected (403)` | The bot is blocked. Unblock it in Telegram |
| `Telegram: unreachable` | No network, or something blocks `api.telegram.org`. Alerts wait and are sent later |
| `ConfigError` in the log | There is a mistake in `config.toml` |
| `Security: access denied` | The service is not in the group Event Log Readers. Run `install.ps1` again |
| Pasting the token does nothing | Right-click only once, or use Shift+Insert |
