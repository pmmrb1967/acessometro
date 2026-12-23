"""Keeps the bot token on disk, encrypted by Windows (DPAPI) for the current account."""

import json
from pathlib import Path

import pywintypes
import win32crypt

from acessometro_agent.notifiers.telegram import Credentials

_NO_PROMPTS = 0x1  # CRYPTPROTECT_UI_FORBIDDEN


class CredentialsError(Exception):
    """The file cannot be read by this account, or is damaged."""


def save(path: Path, credentials: Credentials) -> None:
    text = json.dumps([credentials.token, credentials.chat_id])
    encrypted = win32crypt.CryptProtectData(text.encode(), None, None, None, None, _NO_PROMPTS)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Replaced in one step, so that a failure never leaves half a file.
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(encrypted)
    temporary.replace(path)


def load(path: Path) -> Credentials | None:
    if not path.exists():
        return None
    try:
        _, text = win32crypt.CryptUnprotectData(path.read_bytes(), None, None, None, _NO_PROMPTS)
        token, chat_id = json.loads(text)
        return Credentials(str(token), int(chat_id))
    except (pywintypes.error, ValueError, TypeError):
        raise CredentialsError(f"{path.name} is damaged or belongs to another account") from None
