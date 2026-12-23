import json
import logging
import sqlite3
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import islice
from pathlib import Path

import pytest

from acessometro_agent.collectors import SOURCES, Bookmark, Collector, LogUnavailableError, Source
from acessometro_agent.collectors.collector import PAGE_SIZE
from acessometro_agent.config import Config
from acessometro_agent.events import parse_event
from acessometro_agent.store import Store

START = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
AUDIT = "Microsoft-Windows-Security-Auditing"
PERSON = "S-1-5-21-1000000001-1000000002-1000000003-1001"
MARK = Bookmark(5, datetime(2026, 1, 15, 10, 0, 0, 123456, tzinfo=UTC))


class FakeLog:
    """Windows logs in memory, with the same interface as WindowsLog."""

    def __init__(self) -> None:
        self.records: dict[str, list[str]] = {}
        self.broken: dict[str, str] = {}
        self.reads = 0

    def write(
        self,
        channel: str,
        provider: str,
        event_id: int,
        seconds: float,
        record_id: int | None = None,
        value: str | None = None,
        **fields: str,
    ) -> None:
        log = self.records.setdefault(channel, [])
        record = len(log) + 1 if record_id is None else record_id
        time = (START + timedelta(seconds=seconds)).isoformat()
        data = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in fields.items())
        data += "" if value is None else f"<Data>{value}</Data>"
        log.append(
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="{provider}" /><EventID>{event_id}</EventID>'
            f'<TimeCreated SystemTime="{time}" /><EventRecordID>{record}</EventRecordID>'
            f"<Channel>{channel}</Channel><Computer>TEST-PC</Computer></System>"
            f"<EventData>{data}</EventData></Event>"
        )

    def failed_login(self, seconds: float, record_id: int | None = None) -> None:
        self.write("Security", AUDIT, 4625, seconds, record_id, LogonType="2", SubStatus="x")

    def connection(self, seconds: float) -> None:
        self.write("Application", "chromoting", 1, seconds, value="user@example.com/1")

    def newest(self, channel: str) -> str | None:
        if channel in self.broken:
            raise LogUnavailableError(self.broken[channel])
        log = self.records.get(channel)
        return log[-1] if log else None

    def read(self, source: Source, after: Bookmark) -> Iterator[str]:
        self.reads += 1
        for xml in list(self.records.get(source.channel, [])):
            if "broken" in xml:
                yield xml
                continue
            event = parse_event(xml)
            wanted = event.event_id in source.events.get(event.provider, ())
            newer = event.record_id > after.record_id or event.created_at > after.created_at
            if wanted and newer:
                yield xml


@pytest.fixture
def log() -> FakeLog:
    return FakeLog()


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    with Store(tmp_path / "agent.db") as opened:
        yield opened


def collect(log: FakeLog, store: Store, seconds: float = 0) -> None:
    """One cycle of a new collector, so every call is also a restart."""
    Collector(log, store, Config()).collect(START + timedelta(seconds=seconds))


def queued(store: Store) -> list[str]:
    due = store.due(START + timedelta(days=1), limit=1000)
    return [json.loads(m.payload)["rule"] for m in due]


# Resuming


def test_first_run_starts_from_now(log: FakeLog, store: Store) -> None:
    log.connection(-100)
    collect(log, store)
    assert (store.recent_events(10), queued(store)) == ([], [])

    log.connection(5)
    collect(log, store, 10)
    assert queued(store) == ["R3"]


def test_first_run_with_an_empty_log(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.connection(5)
    collect(log, store, 10)

    assert queued(store) == ["R3"]


def test_events_written_while_stopped_are_read_once(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.connection(5)
    log.connection(4000)
    for _ in range(3):
        collect(log, store, 5000)

    assert len(store.recent_events(10)) == 2
    assert queued(store) == ["R3", "R3"]


def test_a_quiet_log_is_not_queried(log: FakeLog, store: Store) -> None:
    log.connection(-100)
    collect(log, store)
    collect(log, store, 10)

    assert log.reads == 0


def test_a_cleared_log_that_restarts_its_numbers(log: FakeLog, store: Store) -> None:
    for i in range(50):
        log.failed_login(-1000 + i)
    collect(log, store)
    log.records["Security"].clear()
    log.write("Security", "Microsoft-Windows-Eventlog", 1102, 5)
    collect(log, store, 10)

    assert queued(store) == ["R8"]


def test_a_clock_set_back(log: FakeLog, store: Store) -> None:
    log.connection(-1)
    collect(log, store)
    log.connection(-5000)
    collect(log, store, -4990)

    assert queued(store) == ["R3"]


def test_old_events_do_not_return_after_they_are_pruned(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.connection(5)
    collect(log, store, 10)
    store.prune(START + timedelta(days=200))
    log.write("Application", "other", 1, 86400 * 200)
    collect(log, store, 86400 * 200)

    assert store.recent_events(10) == []


# Rules and queue


def test_a_burst_across_cycles_gives_one_alert(log: FakeLog, store: Store) -> None:
    collect(log, store)
    for i in range(8):
        log.failed_login(i)
        collect(log, store, i)

    assert queued(store) == ["R1"]
    groups = store.groups_between(START, START + timedelta(hours=1))
    assert [(g.rule, g.count) for g in groups] == [("R1", 4)]


def test_a_large_backlog_is_read_in_pages(log: FakeLog, store: Store) -> None:
    collect(log, store)
    count = PAGE_SIZE * 2 + 10
    for i in range(count):
        log.failed_login(i * 0.01)
    collect(log, store, 60)

    assert len(store.recent_events(count * 2)) == count
    assert queued(store) == ["R1"]


def test_info_alerts_are_kept_for_the_summary_and_not_sent(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.write("System", "Service Control Manager", 7045, 5, ServiceName="Test")
    collect(log, store, 10)

    assert queued(store) == []
    assert [g.rule for g in store.groups_between(START, START + timedelta(hours=1))] == ["R10"]


def test_messages_carry_only_the_minimum(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.connection(5)
    collect(log, store, 10)

    payload = json.loads(store.due(START + timedelta(days=1))[0].payload)
    assert payload == {
        "rule": "R3",
        "level": "warning",
        "computer": "TEST-PC",
        "occurred_at": "2026-01-15T10:00:05+00:00",
    }


def test_logins_by_windows_itself_are_not_stored(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.write("Security", AUDIT, 4624, 1, LogonType="5", TargetUserSid="S-1-5-18")
    log.write("Security", AUDIT, 4624, 2, LogonType="2", TargetUserSid=PERSON)
    collect(log, store, 10)

    assert [e.fields["LogonType"] for e in store.recent_events(10)] == ["2"]


# Failures


def test_one_broken_log_does_not_stop_the_others(
    log: FakeLog, store: Store, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    log.broken["Security"] = "access denied"
    collector = Collector(log, store, Config())
    collector.collect(START)
    log.connection(5)
    collector.collect(START + timedelta(seconds=10))

    assert queued(store) == ["R3"]
    status = {s.channel: s for s in store.channel_statuses()}
    assert status["Security"].error == "access denied"
    assert status["Security"].last_ok_at is None
    assert status["Application"].error is None
    assert status["Application"].last_ok_at == START + timedelta(seconds=10)
    # Reported when it changes, not every 10 seconds.
    assert [r.message for r in caplog.records].count("Security: access denied") == 1

    log.broken.clear()
    collector.collect(START + timedelta(seconds=20))
    assert "Security: reading again" in [r.message for r in caplog.records]


def test_an_unreadable_event_is_reported_and_the_rest_is_read(
    log: FakeLog, store: Store, caplog: pytest.LogCaptureFixture
) -> None:
    collect(log, store)
    log.records["Application"] = ["<broken secret"]
    log.connection(5)
    collect(log, store, 10)

    assert queued(store) == ["R3"]
    assert "1 unreadable" in caplog.text
    assert "secret" not in caplog.text


def test_an_unreadable_newest_event_does_not_block_the_channel(log: FakeLog, store: Store) -> None:
    collect(log, store)
    log.connection(5)
    log.records["Application"].append("<broken")
    collect(log, store, 10)
    collect(log, store, 20)

    assert queued(store) == ["R3"]


def test_a_failure_while_saving_loses_nothing(
    log: FakeLog, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    collect(log, store)
    log.connection(5)

    def fail(*_: object) -> None:
        raise sqlite3.OperationalError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(store, "enqueue", fail)
        collect(log, store, 10)
    assert store.recent_events(10) == []

    collect(log, store, 20)
    assert queued(store) == ["R3"]


# Queries


def test_query_text() -> None:
    source = Source("Any", {"One": (1, 2), "Two": (3,)})

    assert source.query(MARK) == (
        "*[System[((Provider[@Name='One'] and (EventID=1 or EventID=2))"
        " or (Provider[@Name='Two'] and (EventID=3)))"
        " and (EventRecordID>5 or TimeCreated[@SystemTime>'2026-01-15T10:00:00.124Z'])]]"
    )


def test_bookmark_text_round_trip() -> None:
    assert Bookmark.from_text(MARK.to_text()) == MARK


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows event log")
@pytest.mark.parametrize("source", SOURCES, ids=lambda s: s.channel)
def test_windows_accepts_every_query(source: Source) -> None:
    from acessometro_agent.collectors.windows_log import WindowsLog

    log = WindowsLog()
    try:
        newest = log.newest(source.channel)
    except LogUnavailableError:
        if source.channel == "Security":
            pytest.skip("the Security log needs special rights")
        raise
    assert newest is None or parse_event(newest).channel == source.channel
    for xml in islice(log.read(source, Bookmark(0, START)), 5):
        event = parse_event(xml)
        assert event.event_id in source.events[event.provider]


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows event log")
def test_windows_log_that_does_not_exist() -> None:
    from acessometro_agent.collectors.windows_log import WindowsLog

    with pytest.raises(LogUnavailableError, match="not found"):
        WindowsLog().newest("Acessometro-Does-Not-Exist/Operational")
