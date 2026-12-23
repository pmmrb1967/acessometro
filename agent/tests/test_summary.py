import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, time, timedelta
from pathlib import Path
from threading import Event
from types import MappingProxyType

import httpx
import pytest

from acessometro_agent.collectors import Bookmark, Source
from acessometro_agent.config import Config
from acessometro_agent.events import WindowsEvent
from acessometro_agent.notifiers import Sender, summary_text
from acessometro_agent.notifiers.telegram import Telegram
from acessometro_agent.rules import AlertGroup, Level, count_logins
from acessometro_agent.runner import run
from acessometro_agent.store import Store
from acessometro_agent.summary import queue_summary

SECURITY = "Microsoft-Windows-Security-Auditing"


def local(day: int, hour: int, minute: int = 0, month: int = 1) -> datetime:
    """A time on the clock of this PC, whatever its time zone."""
    return datetime(2026, month, day, hour, minute).astimezone().astimezone(UTC)


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    with Store(tmp_path / "agent.db") as opened:
        yield opened


def alert(key: str, rule: str, count: int, at: datetime) -> AlertGroup:
    level = Level.INFO if rule == "R10" else Level.WARNING
    return AlertGroup(key, rule, level, "TEST-PC", "private@example.com", at, at, count)


def login(number: int, at: datetime, logon: str = "0x1", linked: str = "0x0") -> WindowsEvent:
    fields = {
        "TargetUserSid": "S-1-5-21-1-2-3-1001",
        "TargetUserName": "testuser",
        "LogonType": "2",
        "TargetLogonId": logon,
        "TargetLinkedLogonId": linked,
    }
    return WindowsEvent(
        event_uid=f"login-{number}",
        computer="TEST-PC",
        channel="Security",
        provider=SECURITY,
        event_id=4624,
        record_id=number,
        created_at=at,
        fields=MappingProxyType(fields),
        values=(),
    )


def queued(store: Store) -> list[dict[str, object]]:
    far = datetime(2027, 1, 1, tzinfo=UTC)
    return [json.loads(message.payload) for message in store.due(far)]


def summary(store: Store, now: datetime) -> None:
    queue_summary(store, "TEST-PC", now)


# When


def test_one_summary_a_day_at_nine(store: Store) -> None:
    now = local(14, 20)
    while now < local(17, 8):
        summary(store, now)
        now += timedelta(minutes=10)

    assert [message["end"] for message in queued(store)] == [
        local(15, 9).isoformat(),
        local(16, 9).isoformat(),
    ]


def test_nine_o_clock_follows_the_change_to_summer_time(store: Store) -> None:
    # Last Sunday of March. In a time zone without summer time it also passes.
    now = local(28, 10, month=3)
    while now < local(30, 10, month=3):
        summary(store, now)
        now += timedelta(minutes=10)

    ends = [datetime.fromisoformat(str(m["end"])).astimezone() for m in queued(store)]
    assert [end.time() for end in ends] == [time(9), time(9)]


def test_the_first_run_only_starts_the_count(store: Store) -> None:
    store.save_group(alert("old", "R3", 4, local(14, 10)))
    summary(store, local(14, 12))
    assert queued(store) == []

    summary(store, local(15, 9))
    assert queued(store)[0]["alerts"] == {}
    assert queued(store)[0]["start"] == local(14, 12).isoformat()


def test_a_pc_that_was_off_sends_one_summary_for_the_whole_time(store: Store) -> None:
    summary(store, local(14, 12))
    store.save_group(alert("a", "R3", 1, local(14, 13)))
    for minute in (30, 31, 32):
        summary(store, local(18, 11, minute))

    [message] = queued(store)
    assert message["start"] == local(14, 12).isoformat()
    assert message["end"] == local(18, 11, 30).isoformat()
    assert message["alerts"] == {"R3": 1}

    summary(store, local(19, 9))
    assert len(queued(store)) == 2


def test_a_small_clock_correction_does_not_repeat_the_summary(store: Store) -> None:
    summary(store, local(14, 12))
    summary(store, local(15, 9))
    summary(store, local(15, 8, 59))
    summary(store, local(15, 9))
    assert len(queued(store)) == 1


def test_a_clock_that_was_wrong_does_not_stop_the_summaries(store: Store) -> None:
    summary(store, local(14, 12, month=6))
    summary(store, local(14, 12))
    summary(store, local(15, 9))
    assert len(queued(store)) == 1


# What


def test_everything_is_counted_exactly_once(store: Store) -> None:
    summary(store, local(14, 12))
    group = alert("a", "R3", 2, local(15, 8, 50))
    store.save_group(group)
    store.add_events([login(1, local(15, 8, 50))])
    summary(store, local(15, 9))

    # The same group goes on, and a log that was unreadable delivers an old event.
    store.save_group(replace(group, count=5, last_at=local(15, 9, 10)))
    store.save_group(alert("b", "R10", 1, local(15, 7)))
    store.add_events([login(2, local(15, 7)), login(3, local(15, 10))])
    summary(store, local(16, 9))
    summary(store, local(17, 9))

    counts = [(m["alerts"], m["services"], m["logins"]) for m in queued(store)]
    assert counts == [({"R3": 2}, 0, 1), ({"R3": 3}, 1, 2), ({}, 0, 0)]


def test_a_failure_while_saving_loses_no_counts(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary(store, local(14, 12))
    store.save_group(alert("a", "R3", 2, local(14, 13)))
    with monkeypatch.context() as patch:
        patch.setattr(store, "set_bookmark", lambda *_: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            summary(store, local(15, 9))
    assert queued(store) == []

    summary(store, local(15, 9, 1))
    assert [m["alerts"] for m in queued(store)] == [{"R3": 2}]


def test_the_two_events_of_an_administrator_are_one_login() -> None:
    at = local(14, 12)
    events = [
        login(1, at, "0xa", linked="0xb"),
        login(2, at, "0xb", linked="0xa"),
        login(3, at + timedelta(minutes=1), "0xc"),
        login(4, at + timedelta(hours=1), "0xd", linked="0xa"),
        replace(login(5, at), event_id=4625),
    ]
    assert count_logins(events) == 3


def test_reports_the_logs_that_cannot_be_read(store: Store) -> None:
    summary(store, local(14, 12))
    store.set_channel_status("Security", local(15, 9), "access denied")
    store.set_channel_status("System", local(15, 9), None)
    summary(store, local(15, 9))

    assert queued(store)[0]["unread"] == ["Security"]


def test_the_queue_holds_no_personal_data(store: Store) -> None:
    summary(store, local(14, 12))
    store.save_group(alert("a", "R3", 1, local(14, 13)))
    store.add_events([login(1, local(14, 13))])
    summary(store, local(15, 9))

    text = json.dumps(queued(store))
    for private in ("example.com", "testuser", "S-1-5-21"):
        assert private not in text


# Text


def payload(**changes: object) -> dict[str, object]:
    return {
        "kind": "summary",
        "computer": "TEST-PC",
        "start": local(14, 9).isoformat(),
        "end": local(15, 9).isoformat(),
        "alerts": {},
        "logins": 0,
        "services": 0,
        "unread": [],
    } | changes


def test_text_of_a_quiet_day() -> None:
    assert summary_text(payload(), local(15, 9)) == (
        "\U0001f4cb Daily summary\n"
        "Device: TEST-PC\n"
        "From: 2026-01-14 09:00:00\n"
        "To: 2026-01-15 09:00:00\n"
        "\n"
        "Alerts: none\n"
        "Logins: 0\n"
        "New services: 0\n"
        "\n"
        "\u2705 All Windows logs are being read."
    )


def test_text_with_alerts_problems_and_delay() -> None:
    text = summary_text(
        payload(alerts={"R1": 6, "R3": 7}, logins=5, services=1, unread=["Security"]),
        local(15, 12),
    )
    assert "Alerts:\n- Repeated failed logins x6\n- Remote connection x7\nLogins: 5\n" in text
    assert "\u26a0\ufe0f Not being read, so nothing in it is detected:\n- Security" in text
    assert "All Windows logs" not in text
    assert text.endswith("Late summary: it was made 3 h ago")


# In the main loop


class SilentLog:
    def newest(self, channel: str) -> str | None:
        return None

    def read(self, source: Source, after: Bookmark) -> Iterator[str]:
        return iter(())


class OneCycle(Event):
    """Stops the loop at the end of the first cycle."""

    def wait(self, timeout: float | None = None) -> bool:
        self.set()
        return True


@pytest.mark.parametrize("has_telegram", [True, False])
def test_the_main_loop_sends_the_summary(store: Store, has_telegram: bool) -> None:
    texts: list[str] = []

    def accept(request: httpx.Request) -> httpx.Response:
        texts.append(json.loads(request.content)["text"])
        return httpx.Response(200, json={"ok": True, "result": {}})

    queue_summary(store, "TEST-PC", datetime.now(UTC) - timedelta(days=2))
    telegram = Telegram("123456789:" + "x" * 35, transport=httpx.MockTransport(accept))
    sender = Sender(store, telegram, chat_id=42) if has_telegram else None
    run(SilentLog(), store, Config(), OneCycle(), sender)

    assert [text.splitlines()[0] for text in texts] == (
        ["\U0001f4cb Daily summary"] if has_telegram else []
    )
    # Without Telegram no summary waits, or many would arrive together later.
    assert store.unsent_count() == 0
