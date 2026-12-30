"""The bot token and the chat, stored as described in protected.py."""

import json
from pathlib import Path

from acessometro_agent.notifiers.telegram import Credentials
from acessometro_agent.protected import (
    ACCESS,
    SERVICE_SID,
    CredentialsError,
    damaged,
    load_secret,
    save_secret,
)

__all__ = ["ACCESS", "SERVICE_SID", "CredentialsError", "load", "save"]


def save(path: Path, credentials: Credentials, access: str = ACCESS) -> None:
    save_secret(path, json.dumps([credentials.token, credentials.chat_id]), access)


def load(path: Path) -> Credentials | None:
    text = load_secret(path)
    if text is None:
        return None
    try:
        token, chat_id = json.loads(text)
        return Credentials(str(token), int(chat_id))
    except (ValueError, TypeError):
        raise damaged(path) from None
