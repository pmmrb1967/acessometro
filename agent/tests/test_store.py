import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from acessometro_agent.events import WindowsEvent, parse_event
from acessometro_agent.rules import AlertGroup, Level
from acessometro_agent.store import (
    _MIGRATIONS,
    MAX_RETRY_DELAY,
    RETENTION,
    ChannelStatus,
    Store,
    StoreError,
)

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def fixture(name: str) -> WindowsEvent:
    return parse_event((FIXTURES / f"{name}.xml").read_text(encoding="utf-8"))


WRONG_PIN = fixture("security-4625-wrong-pin")
ROUTE = fixture("chromoting-4-route")
CREATED = fixture("security-4720-account-created")


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "agent.db"


@pytest.fixture
def store(path: Path) -> Iterator[Store]:
    with Store(path) as opened:
        yield opened


# Events


def test_events_come_back_unchanged(store: Store) -> None:
    store.add_events([WRONG_PIN, ROUTE])

    assert store.recent_events(10) == [ROUTE, WRONG_PIN]  # newest first


def test_the_same_event_is_stored_once(store: Store) -> None:
    assert store.add_events([WRONG_PIN, WRONG_PIN]) == [WRONG_PIN]
    assert store.add_events([WRONG_PIN, ROUTE]) == [ROUTE]
    assert len(store.recent_events(10)) == 2


def test_recent_events_respects_the_limit(store: Store) -> None:
    store.add_events([CREATED, WRONG_PIN, ROUTE])

    assert store.recent_events(1) == [CREATED]


# Bookmarks


def test_bookmark_per_channel(store: Store) -> None:
    assert store.bookmark("Security") is None
    store.set_bookmark("Security", "one")
    store.set_bookmark("System", "other")
    store.set_bookmark("Security", "two")

    assert store.bookmark("Security") == "two"
    assert store.bookmark("System") == "other"


# Transactions and restarts


def test_everything_survives_a_restart(path: Path) -> None:
    with Store(path) as store, store.transaction():
        store.add_events([WRONG_PIN])
        store.set_bookmark("Security", "one")
        store.enqueue("a", "payload", NOW)

    with Store(path) as store:
        assert store.recent_events(10) == [WRONG_PIN]
        assert store.bookmark("Security") == "one"
        assert [m.payload for m in store.due(NOW)] == ["payload"]


def test_a_failure_undoes_the_whole_batch(store: Store) -> None:
    def fail_halfway() -> None:
        with store.transaction():
            store.add_events([WRONG_PIN])
            store.enqueue("a", "payload", NOW)
            store.set_bookmark("Security", "one")
            raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="stop"):
        fail_halfway()

    assert store.recent_events(10) == []
    assert store.due(NOW) == []
    assert store.bookmark("Security") is None
    # The next attempt sees the event as new again.
    assert store.add_events([WRONG_PIN]) == [WRONG_PIN]


def test_a_killed_process_leaves_no_partial_batch(path: Path) -> None:
    script = """
import os, sys
from datetime import UTC, datetime
from acessometro_agent.store import Store
store = Store(sys.argv[1])
with store.transaction():
    store.set_bookmark("Security", "saved")
with store.transaction():
    store.set_bookmark("Security", "lost")
    store.enqueue("a", "payload", datetime.now(UTC))
    os._exit(9)
"""
    result = subprocess.run([sys.executable, "-c", script, str(path)], check=False)  # noqa: S603
    assert result.returncode == 9

    with Store(path) as store:
        assert store.bookmark("Security") == "saved"
        assert store.due(datetime.now(UTC) + timedelta(days=1)) == []


def test_reading_works_while_another_connection_writes(path: Path, store: Store) -> None:
    store.set_bookmark("Security", "saved")
    with Store(path) as reader, store.transaction():
        store.set_bookmark("Security", "not yet")

        assert reader.bookmark("Security") == "saved"


# Send queue


def test_queue_keeps_order_and_ignores_repeats(store: Store) -> None:
    assert store.enqueue("a", "first", NOW)
    assert store.enqueue("b", "second", NOW)
    assert not store.enqueue("a", "again", NOW)

    assert [m.payload for m in store.due(NOW)] == ["first", "second"]
    assert [m.payload for m in store.due(NOW, limit=1)] == ["first"]


def test_a_sent_message_leaves_the_queue_and_cannot_return(store: Store) -> None:
    store.enqueue("a", "first", NOW)
    store.mark_sent(store.due(NOW)[0].id, NOW)

    assert not store.enqueue("a", "first", NOW)
    assert store.due(NOW + timedelta(days=1)) == []


def test_failures_wait_longer_each_time_without_blocking_others(store: Store) -> None:
    store.enqueue("a", "failing", NOW)
    store.enqueue("b", "other", NOW)
    time = NOW
    waits = []
    for _ in range(10):
        message = next(m for m in store.due(time) if m.payload == "failing")
        store.mark_failed(message.id, time)
        assert [m.payload for m in store.due(time)] == ["other"]
        start = time
        while not any(m.payload == "failing" for m in store.due(time)):
            time += timedelta(seconds=5)
        waits.append(int((time - start).total_seconds()))

    assert waits == [5, 10, 20, 40, 80, 160, 320, 640, 900, 900]


def test_failure_count_can_grow_without_limit(store: Store) -> None:
    store.enqueue("a", "payload", NOW)
    message = store.due(NOW)[0]
    with store.transaction():  # one commit instead of 2000, only to keep the test fast
        for _ in range(2000):
            store.mark_failed(message.id, NOW)

    assert store.due(NOW + MAX_RETRY_DELAY)[0].attempts == 2000


def test_a_clock_set_back_does_not_hold_messages(store: Store) -> None:
    store.enqueue("a", "payload", NOW + timedelta(days=365))

    assert [m.payload for m in store.due(NOW)] == ["payload"]


# Retention


def test_prune_removes_only_what_is_older_than_90_days(store: Store) -> None:
    assert timedelta(days=90) == RETENTION
    store.add_events([WRONG_PIN, CREATED])

    store.prune(CREATED.created_at + RETENTION)

    assert store.recent_events(10) == [CREATED]


def test_prune_never_removes_unsent_messages(store: Store) -> None:
    store.enqueue("sent", "sent", NOW)
    store.mark_sent(store.due(NOW)[0].id, NOW)
    store.enqueue("unsent", "unsent", NOW)
    much_later = NOW + timedelta(days=1000)

    store.prune(much_later)

    assert [m.payload for m in store.due(much_later)] == ["unsent"]
    assert store.enqueue("sent", "sent", much_later)  # the old row is gone


# Safety


def test_times_without_zone_are_rejected(store: Store) -> None:
    with pytest.raises(ValueError, match="time zone"):
        store.enqueue("a", "payload", datetime(2026, 1, 15))  # noqa: DTZ001


def test_times_are_compared_in_utc(store: Store) -> None:
    store.enqueue("a", "payload", NOW.astimezone(timezone(timedelta(hours=5))))

    assert len(store.due(NOW)) == 1


def test_hostile_text_is_stored_as_text(store: Store) -> None:
    text = "'); DROP TABLE events; --"
    store.set_bookmark(text, text)
    store.enqueue(text, text, NOW)

    assert store.bookmark(text) == text
    assert store.due(NOW)[0].payload == text
    assert store.recent_events(1) == []


def test_refuses_a_database_from_a_newer_version(path: Path) -> None:
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version = 99")
    db.close()

    with pytest.raises(StoreError, match="newer"):
        Store(path)


def test_upgrades_a_database_from_the_first_version(path: Path) -> None:
    db = sqlite3.connect(path)
    db.executescript(_MIGRATIONS[0] + "PRAGMA user_version = 1;")
    db.execute(
        "INSERT INTO alert_groups VALUES ('k', 'R3', 'warning', 'TEST-PC', '',"
        " '2026-01-15T12:00:00.000000+00:00', '2026-01-15T12:00:00.000000+00:00', 2)"
    )
    db.commit()
    db.close()

    for _ in range(2):
        with Store(path) as store:
            assert [group.count for group in store.recent_groups(5)] == [2]
            assert store.unreported_alerts() == [("R3", 2)]
            assert [group.count for group in store.alerts_for_cloud(5)] == [2]


# Alert groups and channel status


def alert_group(key: str, first_at: datetime, count: int = 1) -> AlertGroup:
    return AlertGroup(
        key=key,
        rule="R3",
        level=Level.WARNING,
        computer="TEST-PC",
        subject="chromoting:user@example.com",
        first_at=first_at,
        last_at=first_at,
        count=count,
    )


def test_groups_are_updated_and_found_by_time(store: Store) -> None:
    store.save_group(alert_group("old", NOW - timedelta(hours=1)))
    store.save_group(alert_group("new", NOW))
    store.save_group(alert_group("new", NOW, count=3))

    assert store.groups_between(NOW - timedelta(minutes=30), NOW) == [
        alert_group("new", NOW, count=3)
    ]


def test_events_between_includes_both_limits(store: Store) -> None:
    store.add_events([WRONG_PIN, ROUTE, CREATED])

    assert store.events_between(WRONG_PIN.created_at, ROUTE.created_at) == [WRONG_PIN, ROUTE]


def test_prune_removes_old_groups(store: Store) -> None:
    store.save_group(alert_group("old", NOW))
    store.save_group(alert_group("new", NOW + timedelta(days=1)))

    store.prune(NOW + RETENTION + timedelta(hours=1))

    assert [g.key for g in store.groups_between(NOW, NOW + RETENTION)] == ["new"]


def test_channel_status_keeps_the_last_good_reading(store: Store) -> None:
    later = NOW + timedelta(minutes=1)
    store.set_channel_status("Security", NOW, None)
    store.set_channel_status("Security", later, "access denied")
    store.set_channel_status("System", later, "not found")

    assert store.channel_statuses() == [
        ChannelStatus("Security", NOW, "access denied"),
        ChannelStatus("System", None, "not found"),
    ]
