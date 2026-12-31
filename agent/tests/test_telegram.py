import json
import logging
import sys
import traceback
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from acessometro_agent.notifiers import Sender, alert_text
from acessometro_agent.notifiers.telegram import (
    Credentials,
    RejectedError,
    SlowDownError,
    Telegram,
    UnreachableError,
)
from acessometro_agent.store import Store

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
TOKEN = "123456789:" + "FAKE-token_" * 3 + "xx"
OK = httpx.Response(200, json={"ok": True, "result": {}})
Handler = Callable[[httpx.Request], httpx.Response]


def telegram(handler: Handler) -> Telegram:
    return Telegram(TOKEN, transport=httpx.MockTransport(handler))


def failure(code: int, **parameters: int) -> httpx.Response:
    body = {"ok": False, "error_code": code, "description": "x", "parameters": parameters}
    return httpx.Response(code, json=body)


class Server:
    """Answers with the planned responses in turn, then always accepts."""

    def __init__(self, *planned: httpx.Response | Exception) -> None:
        self.planned = list(planned)
        self.requests: list[httpx.Request] = []
        self.accepted: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.planned.pop(0) if self.planned else OK
        if isinstance(answer, Exception):
            raise answer
        if answer.status_code == 200:
            self.accepted.append(json.loads(request.content)["text"])
        return answer

    @property
    def texts(self) -> list[str]:
        return [json.loads(r.content)["text"] for r in self.requests]


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    with Store(tmp_path / "agent.db") as opened:
        yield opened


def queue(store: Store, key: str, occurred_at: datetime = NOW, computer: str = "TEST-PC") -> None:
    payload = {
        "rule": "R3",
        "level": "warning",
        "computer": computer,
        "occurred_at": occurred_at.isoformat(),
    }
    store.enqueue(key, json.dumps(payload), occurred_at)


def sender(store: Store, server: Server) -> Sender:
    return Sender(store, telegram(server), chat_id=42)


# Telegram


def test_sends_plain_text_to_the_chat() -> None:
    server = Server()
    telegram(server).send(42, "hello")

    request = server.requests[0]
    assert str(request.url) == f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    assert json.loads(request.content) == {"chat_id": 42, "text": "hello"}


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (httpx.ConnectError("x"), UnreachableError),
        (httpx.ReadTimeout("x"), UnreachableError),
        (httpx.Response(502, text="<html>"), UnreachableError),
        (httpx.Response(200, text="login page of a hotel"), UnreachableError),
        (httpx.Response(302, headers={"location": "https://other.example"}), UnreachableError),
        (failure(429, retry_after=7), SlowDownError),
        (failure(401), RejectedError),
        (failure(400), RejectedError),
    ],
)
def test_failures_are_told_apart(answer: httpx.Response | Exception, error: type) -> None:
    server = Server(answer)
    with pytest.raises(error):
        telegram(server).send(42, "hello")
    assert len(server.requests) == 1
    # Any answer from Telegram proves that there is network.
    assert telegram(lambda request: _raise(answer)).answers() is (error is not UnreachableError)


def _raise(answer: httpx.Response | Exception) -> httpx.Response:
    if isinstance(answer, Exception):
        raise answer
    return answer


@pytest.mark.parametrize(
    "answer",
    [httpx.ConnectError(f"bot{TOKEN}"), httpx.Response(502), failure(401), failure(429), OK],
)
def test_the_token_never_appears_in_errors_or_logs(
    answer: httpx.Response | Exception, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    logging.getLogger().setLevel(logging.INFO)
    caught: Exception | None = None
    try:
        telegram(Server(answer)).send(42, "hello")
    except (UnreachableError, SlowDownError, RejectedError) as error:
        caught = error
    # What the console would print for it, with the errors that caused it.
    shown = "".join(traceback.format_exception(caught)) if caught else ""
    assert TOKEN not in shown
    assert TOKEN not in caplog.text
    assert TOKEN not in repr(Credentials(TOKEN, 42))


def test_finds_the_chat_that_sent_the_code() -> None:
    def message(chat: int, kind: str, text: str) -> dict[str, object]:
        return {"update_id": 1, "message": {"chat": {"id": chat, "type": kind}, "text": text}}

    updates = [
        message(1, "private", "/start"),
        message(2, "group", "abc123"),
        {"update_id": 2, "edited_message": {}},
        message(3, "private", "/start abc123"),
    ]
    answer = httpx.Response(200, json={"ok": True, "result": updates})

    assert telegram(lambda _: answer).chat_that_sent("abc123") == 3
    assert telegram(lambda _: answer).chat_that_sent("other") is None


# Text


def test_text_has_the_type_device_and_time_only() -> None:
    text = alert_text("R3", "warning", "TEST-PC", NOW, NOW + timedelta(seconds=30))

    local = NOW.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    assert text == f"\u26a0\ufe0f WARNING: Remote connection\nDevice: TEST-PC\nTime: {local}"


def test_a_late_alert_says_so() -> None:
    text = alert_text("R1", "critical", "TEST-PC", NOW, NOW + timedelta(hours=3))

    assert text.startswith("\U0001f534 CRITICAL: Repeated failed logins")
    assert text.endswith("Late alert: it happened 3 h ago")


# Sender


def test_sends_each_alert_once(store: Store) -> None:
    server = Server()
    queue(store, "a")
    for seconds in (0, 10, 20):
        sender(store, server).send_due(NOW + timedelta(seconds=seconds))

    assert len(server.requests) == 1


def test_a_long_offline_period_loses_and_repeats_nothing(store: Store) -> None:
    down = [httpx.ConnectError("x") for _ in range(12)]
    server = Server(*down)
    active = sender(store, server)
    delivered_at = None
    for cycle in range(120):
        now = NOW + timedelta(seconds=10 * cycle)
        if cycle % 20 == 0 and cycle < 60:
            queue(store, f"k{cycle}", now, computer=f"PC{cycle}")
        if cycle * 10 >= 600:
            server.planned.clear()
        elif not server.planned:
            server.planned.append(httpx.ConnectError("x"))
        active.send_due(now)
        if delivered_at is None and store.unsent_count() == 0:
            delivered_at = now

    # Offline for 10 minutes: everything arrives within a minute and a bit.
    assert delivered_at is not None
    assert delivered_at - NOW <= timedelta(minutes=11, seconds=10)
    assert [text.split()[5] for text in server.accepted] == ["PC0", "PC20", "PC40"]


def test_offline_tries_are_spaced_out(store: Store) -> None:
    server = Server(*[httpx.ConnectError("x") for _ in range(100)])
    active = sender(store, server)
    for i in range(10):
        queue(store, str(i))
    for second in range(300):
        active.send_due(NOW + timedelta(seconds=second))

    # 5, 10, 20, 40, 60, 60... and one request each time, not one per alert.
    assert len(server.requests) == 8


def test_waits_as_long_as_telegram_asks(store: Store) -> None:
    server = Server(failure(429, retry_after=30))
    active = sender(store, server)
    queue(store, "a")
    active.send_due(NOW)
    active.send_due(NOW + timedelta(seconds=29))
    assert len(server.requests) == 1

    active.send_due(NOW + timedelta(seconds=30))
    assert store.unsent_count() == 0


def test_one_rejected_message_does_not_block_the_others(store: Store) -> None:
    server = Server(failure(400))
    queue(store, "a", computer="ONE")
    queue(store, "b", computer="TWO")
    sender(store, server).send_due(NOW)

    assert ["ONE" in t for t in server.texts] == [True, False]
    assert store.unsent_count() == 1


def test_a_damaged_message_does_not_block_the_others(store: Store) -> None:
    server = Server()
    store.enqueue("bad", "{}", NOW)
    queue(store, "b")
    sender(store, server).send_due(NOW)

    assert len(server.requests) == 1
    assert store.unsent_count() == 1


def test_a_wrong_token_is_reported_once_and_nothing_is_lost(
    store: Store, caplog: pytest.LogCaptureFixture
) -> None:
    server = Server(*[failure(401) for _ in range(50)])
    active = sender(store, server)
    queue(store, "a")
    for second in range(0, 300, 10):
        active.send_due(NOW + timedelta(seconds=second))

    assert store.unsent_count() == 1
    assert caplog.text.count("Telegram: rejected (401)") == 1


def test_sends_only_a_few_messages_per_cycle(store: Store) -> None:
    server = Server()
    for i in range(30):
        queue(store, str(i))
    sender(store, server).send_due(NOW)

    assert len(server.requests) == 5


def test_a_clock_set_back_does_not_hold_the_sender(store: Store) -> None:
    server = Server(httpx.ConnectError("x"))
    active = sender(store, server)
    queue(store, "a")
    active.send_due(NOW)
    active.send_due(NOW - timedelta(days=1))

    assert store.unsent_count() == 0


# Credentials


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows DPAPI")
def test_credentials_are_encrypted_on_disk(tmp_path: Path) -> None:
    from acessometro_agent.notifiers.credentials import load, save

    path = tmp_path / "telegram.bin"
    assert load(path) is None
    save(path, Credentials(TOKEN, 42), access="D:P(A;;FA;;;OW)")

    assert load(path) == Credentials(TOKEN, 42)
    content = path.read_bytes()
    assert TOKEN.encode() not in content
    assert TOKEN.encode("utf-16-le") not in content


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows DPAPI")
def test_damaged_credentials_are_an_error_without_content(tmp_path: Path) -> None:
    from acessometro_agent.notifiers.credentials import CredentialsError, load

    path = tmp_path / "telegram.bin"
    path.write_bytes(b"private")
    with pytest.raises(CredentialsError) as caught:
        load(path)
    assert "private" not in str(caught.value)
