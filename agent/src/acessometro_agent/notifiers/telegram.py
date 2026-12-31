"""Telegram Bot API. The token is part of every address, so no address may be logged."""

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

_API = "https://api.telegram.org"
_TOKEN = re.compile(r"[0-9]{5,20}:[A-Za-z0-9_-]{30,100}")
_MAX_WAIT_SECONDS = 3600

# httpx logs the address of each request, and with it the token.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


class UnreachableError(Exception):
    """No valid answer from Telegram: no network, or a problem on its side."""


class SlowDownError(Exception):
    """Telegram asked to wait."""

    def __init__(self, seconds: int) -> None:
        super().__init__(f"wait {seconds} s")
        self.seconds = seconds


class RejectedError(Exception):
    """Telegram refused the request."""

    def __init__(self, code: int) -> None:
        super().__init__(f"rejected ({code})")
        self.code = code


@dataclass(frozen=True, slots=True)
class Credentials:
    token: str = field(repr=False)
    chat_id: int = field(repr=False)


def is_token(text: str) -> bool:
    return _TOKEN.fullmatch(text) is not None


class Telegram:
    def __init__(self, token: str, transport: httpx.BaseTransport | None = None) -> None:
        self._token = token
        # trust_env=False: a proxy set in the environment must not receive the alerts.
        self._client = httpx.Client(timeout=5, trust_env=False, transport=transport)

    def send(self, chat_id: int, text: str) -> None:
        self._call("sendMessage", {"chat_id": chat_id, "text": text})

    def answers(self) -> bool:
        """Is there network? A refusal is an answer too."""
        try:
            self._call("getMe", {})
        except UnreachableError:
            return False
        except (RejectedError, SlowDownError):
            pass
        return True

    def bot_name(self) -> str:
        return str(self._call("getMe", {})["username"])

    def chat_that_sent(self, code: str) -> int | None:
        """The private chat that sent this code to the bot, if any."""
        for update in self._call("getUpdates", {"allowed_updates": ["message"]}):
            message = update.get("message", {})
            chat = message.get("chat", {})
            words = message.get("text", "").split()
            if chat.get("type") == "private" and code in words:
                return int(chat["id"])
        return None

    def _call(self, method: str, parameters: Mapping[str, object]) -> Any:
        try:
            response = self._client.post(f"{_API}/bot{self._token}/{method}", json=parameters)
            body = response.json()
        except (httpx.HTTPError, ValueError) as error:
            # "from None": the original error can hold the address.
            raise UnreachableError(f"unreachable ({type(error).__name__})") from None
        if response.status_code == 200 and isinstance(body, dict) and body.get("ok") is True:
            return body.get("result")
        if response.status_code == 429:
            raise SlowDownError(_wait(body))
        if 400 <= response.status_code < 500:
            raise RejectedError(response.status_code)
        raise UnreachableError(f"unreachable (HTTP {response.status_code})")


def _wait(body: Any) -> int:
    parameters = body.get("parameters") if isinstance(body, dict) else None
    seconds = parameters.get("retry_after") if isinstance(parameters, dict) else None
    if not isinstance(seconds, int):
        return 30
    return min(max(seconds, 1), _MAX_WAIT_SECONDS)
