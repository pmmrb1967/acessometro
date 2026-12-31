"""Sends the queue to Telegram, without losing alerts and without insisting too much."""

import json
import logging
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from acessometro_agent import strings
from acessometro_agent.notifiers.telegram import (
    RejectedError,
    SlowDownError,
    Telegram,
    UnreachableError,
)
from acessometro_agent.store import Store

_PER_CYCLE = 5
_FIRST_WAIT = timedelta(seconds=5)
# Short, so that alerts arrive soon after the network is back.
_MAX_WAIT_OFFLINE = timedelta(minutes=1)
_MAX_WAIT_REJECTED = timedelta(minutes=15)
_LATE = timedelta(minutes=5)
_MAX_DEVICE_CHARS = 64

_logger = logging.getLogger(__name__)


class Sender:
    def __init__(self, store: Store, telegram: Telegram, chat_id: int) -> None:
        self._store = store
        self._telegram = telegram
        self._chat_id = chat_id
        self._failures = 0
        self._paused_at: datetime | None = None
        self._pause = timedelta(0)
        self._error: str | None = None

    def send_due(self, now: datetime) -> None:
        """Send a few alerts. Stops at the first failure that would affect them all."""
        # "<=": if the clock was set back, the pause no longer makes sense.
        if self._paused_at is not None and self._paused_at <= now < self._paused_at + self._pause:
            return
        self._paused_at = None

        for message in self._store.due(now, _PER_CYCLE):
            try:
                text = _text_of(message.payload, now)
            except (ValueError, KeyError, TypeError):
                _logger.error("Telegram: message %d is damaged", message.id)
                self._store.mark_failed(message.id, now)
                continue
            try:
                self._telegram.send(self._chat_id, text)
            except UnreachableError as error:
                self._wait(now, _MAX_WAIT_OFFLINE, str(error))
                return
            except SlowDownError as error:
                self._paused_at, self._pause = now, timedelta(seconds=error.seconds)
                return
            except RejectedError as error:
                if error.code != 400:
                    # The token or the chat is wrong, so every message would fail.
                    self._wait(now, _MAX_WAIT_REJECTED, str(error))
                    return
                self._report(str(error))
                self._store.mark_failed(message.id, now)
                continue
            self._store.mark_sent(message.id, now)
            self._failures = 0
            self._report(None)

    def _wait(self, now: datetime, maximum: timedelta, error: str) -> None:
        self._paused_at = now
        self._pause = min(_FIRST_WAIT * 2 ** min(self._failures, 16), maximum)
        self._failures += 1
        self._report(error)

    def _report(self, error: str | None) -> None:
        """Log changes only, not every attempt."""
        if error == self._error:
            return
        if error is None:
            _logger.info("Telegram: sending again")
        else:
            _logger.error("Telegram: %s", error)
        self._error = error


def _text_of(payload: str, now: datetime) -> str:
    alert = json.loads(payload)
    if alert.get("kind") == "summary":
        return summary_text(alert, now)
    if alert.get("kind") in ("cloud-lost", "cloud-back"):
        return cloud_text(alert, now)
    occurred_at = datetime.fromisoformat(alert["occurred_at"])
    return alert_text(alert["rule"], alert["level"], alert["computer"], occurred_at, now)


def alert_text(rule: str, level: str, computer: str, occurred_at: datetime, now: datetime) -> str:
    lines = [
        f"{strings.LEVEL_NAMES[level]}: {strings.RULE_NAMES[rule]}",
        strings.ALERT_DEVICE.format(device=computer[:_MAX_DEVICE_CHARS]),
        strings.ALERT_TIME.format(time=strings.local_time(occurred_at)),
    ]
    if now - occurred_at > _LATE:
        lines.append(strings.ALERT_LATE.format(age=strings.age(now - occurred_at)))
    return "\n".join(lines)


def cloud_text(message: Mapping[str, Any], now: datetime) -> str:
    since = datetime.fromisoformat(message["since"])
    at = datetime.fromisoformat(message["at"])
    lost = message["kind"] == "cloud-lost"
    lines = [
        f"{strings.LEVEL_NAMES['warning']}: {strings.CLOUD_LOST}" if lost else strings.CLOUD_BACK,
        strings.ALERT_DEVICE.format(device=message["computer"][:_MAX_DEVICE_CHARS]),
        strings.CLOUD_SINCE.format(time=strings.local_time(since)),
        strings.CLOUD_LOST_MEANS
        if lost
        else strings.CLOUD_UNTIL.format(time=strings.local_time(at)),
    ]
    if now - at > _LATE:
        lines.append(strings.CLOUD_LATE.format(age=strings.age(now - at)))
    return "\n".join(lines)


def summary_text(summary: Mapping[str, Any], now: datetime) -> str:
    end = datetime.fromisoformat(summary["end"])
    start = datetime.fromisoformat(summary["start"])
    lines = [
        strings.SUMMARY_TITLE,
        strings.ALERT_DEVICE.format(device=summary["computer"][:_MAX_DEVICE_CHARS]),
        strings.SUMMARY_FROM.format(time=strings.local_time(start)),
        strings.SUMMARY_TO.format(time=strings.local_time(end)),
        "",
        strings.SUMMARY_ALERTS if summary["alerts"] else strings.SUMMARY_NO_ALERTS,
    ]
    for rule, count in summary["alerts"].items():
        lines.append(strings.SUMMARY_ALERT.format(name=strings.RULE_NAMES[rule], count=count))
    lines += [
        strings.SUMMARY_LOGINS.format(count=summary["logins"]),
        strings.SUMMARY_SERVICES.format(count=summary["services"]),
        "",
        strings.SUMMARY_UNREAD if summary["unread"] else strings.SUMMARY_ALL_READ,
    ]
    lines += [strings.SUMMARY_CHANNEL.format(channel=channel) for channel in summary["unread"]]
    if now - end > _LATE:
        lines.append(strings.SUMMARY_LATE.format(age=strings.age(now - end)))
    return "\n".join(lines)
