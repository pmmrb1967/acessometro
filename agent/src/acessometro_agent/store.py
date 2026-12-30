"""Local SQLite database: events, alert groups, send queue and read bookmarks."""

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType, TracebackType
from typing import Self

from acessometro_agent.events import WindowsEvent
from acessometro_agent.rules import AlertGroup, Level

RETENTION = timedelta(days=90)
FIRST_RETRY_DELAY = timedelta(seconds=5)
MAX_RETRY_DELAY = timedelta(minutes=15)

# One script per version. Never change one that was released: add another.
_MIGRATIONS = (
    """
CREATE TABLE events (
    event_uid TEXT PRIMARY KEY,
    computer TEXT NOT NULL,
    channel TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    record_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    fields TEXT NOT NULL,
    field_values TEXT NOT NULL
) STRICT;
CREATE INDEX events_created_at ON events (created_at);

CREATE TABLE bookmarks (
    channel TEXT PRIMARY KEY,
    bookmark TEXT NOT NULL
) STRICT;

CREATE TABLE alert_groups (
    key TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    level TEXT NOT NULL,
    computer TEXT NOT NULL,
    subject TEXT NOT NULL,
    first_at TEXT NOT NULL,
    last_at TEXT NOT NULL,
    count INTEGER NOT NULL
) STRICT;
CREATE INDEX alert_groups_first_at ON alert_groups (first_at);

CREATE TABLE channel_status (
    channel TEXT PRIMARY KEY,
    last_ok_at TEXT,
    error TEXT
) STRICT;

CREATE TABLE outbox (
    id INTEGER PRIMARY KEY,
    message_key TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    sent_at TEXT
) STRICT;
CREATE INDEX outbox_unsent ON outbox (id) WHERE sent_at IS NULL;
""",
    # What the daily summary has already counted.
    """
ALTER TABLE events ADD COLUMN reported INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alert_groups ADD COLUMN reported_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX events_unreported ON events (created_at) WHERE reported = 0;
""",
    # What the cloud already has, or does not need.
    """
ALTER TABLE events ADD COLUMN in_cloud INTEGER NOT NULL DEFAULT 0;
ALTER TABLE alert_groups ADD COLUMN cloud_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX events_for_cloud ON events (created_at) WHERE in_cloud = 0;
CREATE INDEX alert_groups_for_cloud ON alert_groups (first_at) WHERE count > cloud_count;
""",
)


class StoreError(RuntimeError):
    """The database cannot be used by this version of the agent."""


@dataclass(frozen=True, slots=True)
class QueuedMessage:
    id: int
    payload: str
    attempts: int


@dataclass(frozen=True, slots=True)
class ChannelStatus:
    channel: str
    last_ok_at: datetime | None
    error: str | None


class Store:
    """Use from one thread. Group related writes with transaction()."""

    def __init__(self, path: Path | str) -> None:
        # isolation_level=None: transactions start only where this class says so.
        self._db = sqlite3.connect(path, isolation_level=None, timeout=5)
        try:
            # WAL lets "recent" read while the service writes. FULL keeps every
            # commit after a power cut, so a sent alert is not sent again.
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = FULL")
            self._create_schema()
        except BaseException:
            self._db.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Save everything inside the block, or nothing. An inner block joins the outer one."""
        if self._db.in_transaction:
            yield
            return
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

    # Events

    def add_events(self, events: Iterable[WindowsEvent]) -> list[WindowsEvent]:
        """Store events and return only those that were not stored before."""
        new = []
        with self.transaction():
            for event in events:
                cursor = self._db.execute(
                    "INSERT INTO events (event_uid, computer, channel, provider, event_id,"
                    " record_id, created_at, fields, field_values)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT (event_uid) DO NOTHING",
                    (
                        event.event_uid,
                        event.computer,
                        event.channel,
                        event.provider,
                        event.event_id,
                        event.record_id,
                        _to_text(event.created_at),
                        json.dumps(dict(event.fields)),
                        json.dumps(event.values),
                    ),
                )
                if cursor.rowcount == 1:
                    new.append(event)
        return new

    def recent_events(self, limit: int) -> list[WindowsEvent]:
        """The latest events, newest first."""
        return self._events(
            "SELECT * FROM events ORDER BY created_at DESC, rowid DESC LIMIT ?", limit
        )

    def events_between(self, start: datetime, end: datetime) -> list[WindowsEvent]:
        """Events in time order, including both limits."""
        return self._events(
            "SELECT * FROM events WHERE created_at BETWEEN ? AND ? ORDER BY created_at, rowid",
            _to_text(start),
            _to_text(end),
        )

    def _events(self, query: str, *parameters: str | int) -> list[WindowsEvent]:
        return [
            WindowsEvent(
                event_uid=row[0],
                computer=row[1],
                channel=row[2],
                provider=row[3],
                event_id=row[4],
                record_id=row[5],
                created_at=datetime.fromisoformat(row[6]),
                fields=MappingProxyType(json.loads(row[7])),
                values=tuple(json.loads(row[8])),
            )
            for row in self._db.execute(query, parameters)
        ]

    # Bookmarks

    def bookmark(self, channel: str) -> str | None:
        row = self._db.execute(
            "SELECT bookmark FROM bookmarks WHERE channel = ?", (channel,)
        ).fetchone()
        return None if row is None else str(row[0])

    def set_bookmark(self, channel: str, bookmark: str) -> None:
        """Call it in the same transaction as the events it covers."""
        self._db.execute(
            "INSERT INTO bookmarks VALUES (?, ?)"
            " ON CONFLICT (channel) DO UPDATE SET bookmark = excluded.bookmark",
            (channel, bookmark),
        )

    # Alert groups

    def save_group(self, group: AlertGroup) -> None:
        self._db.execute(
            "INSERT INTO alert_groups"
            " (key, rule, level, computer, subject, first_at, last_at, count)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (key) DO UPDATE SET last_at = excluded.last_at, count = excluded.count",
            (
                group.key,
                group.rule,
                group.level.value,
                group.computer,
                group.subject,
                _to_text(group.first_at),
                _to_text(group.last_at),
                group.count,
            ),
        )

    def groups_between(self, start: datetime, end: datetime) -> list[AlertGroup]:
        """Groups that began in this period, including both limits."""
        return self._groups(
            "SELECT * FROM alert_groups WHERE first_at BETWEEN ? AND ? ORDER BY first_at, rowid",
            _to_text(start),
            _to_text(end),
        )

    def recent_groups(self, limit: int) -> list[AlertGroup]:
        """The latest alerts, newest first."""
        return self._groups(
            "SELECT * FROM alert_groups ORDER BY first_at DESC, rowid DESC LIMIT ?", limit
        )

    def _groups(self, query: str, *parameters: str | int) -> list[AlertGroup]:
        return [
            AlertGroup(
                key=row[0],
                rule=row[1],
                level=Level(row[2]),
                computer=row[3],
                subject=row[4],
                first_at=datetime.fromisoformat(row[5]),
                last_at=datetime.fromisoformat(row[6]),
                count=row[7],
            )
            for row in self._db.execute(query, parameters)
        ]

    # Daily summary

    def unreported_events(self) -> list[WindowsEvent]:
        """Events that no summary has counted yet, in time order."""
        return self._events("SELECT * FROM events WHERE reported = 0 ORDER BY created_at, rowid")

    def unreported_alerts(self) -> list[tuple[str, int]]:
        """The rule and the new detections of each group, since the last summary."""
        return self._db.execute(
            "SELECT rule, count - reported_count FROM alert_groups"
            " WHERE count > reported_count ORDER BY rule"
        ).fetchall()

    def mark_reported(self) -> None:
        """Call it in the same transaction as the summary."""
        self._db.execute("UPDATE events SET reported = 1 WHERE reported = 0")
        self._db.execute(
            "UPDATE alert_groups SET reported_count = count WHERE count > reported_count"
        )

    # Reports to the cloud

    def skip_history_for_cloud(self) -> None:
        """Nothing stored until now goes to the cloud."""
        self._db.execute("UPDATE events SET in_cloud = 1 WHERE in_cloud = 0")
        self._db.execute("UPDATE alert_groups SET cloud_count = count WHERE count > cloud_count")

    def events_for_cloud(self, limit: int) -> list[WindowsEvent]:
        """Events that the cloud does not have, oldest first."""
        return self._events(
            "SELECT * FROM events WHERE in_cloud = 0 ORDER BY created_at, rowid LIMIT ?", limit
        )

    def alerts_for_cloud(self, limit: int) -> list[AlertGroup]:
        """Alerts that are new to the cloud or whose count has grown, oldest first."""
        return self._groups(
            "SELECT * FROM alert_groups WHERE count > cloud_count ORDER BY first_at, rowid LIMIT ?",
            limit,
        )

    def mark_events_for_cloud(self, events: Iterable[WindowsEvent]) -> None:
        self._db.executemany(
            "UPDATE events SET in_cloud = 1 WHERE event_uid = ?",
            [(event.event_uid,) for event in events],
        )

    def mark_alerts_for_cloud(self, alerts: Iterable[AlertGroup]) -> None:
        """The count is the one that was sent: a later one still has to go."""
        self._db.executemany(
            "UPDATE alert_groups SET cloud_count = ? WHERE key = ?",
            [(alert.count, alert.key) for alert in alerts],
        )

    # Channel status

    def set_channel_status(self, channel: str, now: datetime, error: str | None) -> None:
        """Record a reading. A failed one keeps the time of the last good one."""
        self._db.execute(
            "INSERT INTO channel_status VALUES (?, ?, ?) ON CONFLICT (channel) DO UPDATE SET"
            " last_ok_at = coalesce(excluded.last_ok_at, last_ok_at), error = excluded.error",
            (channel, _to_text(now) if error is None else None, error),
        )

    def channel_statuses(self) -> list[ChannelStatus]:
        rows = self._db.execute(
            "SELECT channel, last_ok_at, error FROM channel_status ORDER BY channel"
        )
        return [
            ChannelStatus(
                row[0], None if row[1] is None else datetime.fromisoformat(row[1]), row[2]
            )
            for row in rows
        ]

    # Send queue

    def enqueue(self, message_key: str, payload: str, now: datetime) -> bool:
        """Queue a message. Returns False if this key was already queued or sent."""
        cursor = self._db.execute(
            "INSERT INTO outbox (message_key, payload, next_attempt_at) VALUES (?, ?, ?)"
            " ON CONFLICT (message_key) DO NOTHING",
            (message_key, payload, _to_text(now)),
        )
        return cursor.rowcount == 1

    def due(self, now: datetime, limit: int = 20) -> list[QueuedMessage]:
        """Unsent messages to try now, oldest first."""
        # No wait is longer than MAX_RETRY_DELAY. A later time means that the
        # clock was set back, and the message must not wait for the old clock.
        rows = self._db.execute(
            "SELECT id, payload, attempts FROM outbox WHERE sent_at IS NULL"
            " AND (next_attempt_at <= ? OR next_attempt_at > ?) ORDER BY id LIMIT ?",
            (_to_text(now), _to_text(now + MAX_RETRY_DELAY), limit),
        )
        return [QueuedMessage(*row) for row in rows]

    def unsent_count(self) -> int:
        row = self._db.execute("SELECT count(*) FROM outbox WHERE sent_at IS NULL").fetchone()
        return int(row[0])

    def mark_sent(self, message_id: int, now: datetime) -> None:
        self._db.execute("UPDATE outbox SET sent_at = ? WHERE id = ?", (_to_text(now), message_id))

    def mark_failed(self, message_id: int, now: datetime) -> None:
        """Schedule the next attempt, waiting twice as long each time up to the maximum."""
        with self.transaction():
            row = self._db.execute(
                "SELECT attempts FROM outbox WHERE id = ?", (message_id,)
            ).fetchone()
            if row is None:
                return
            # The exponent is capped because the number of attempts has no limit.
            delay = min(FIRST_RETRY_DELAY * 2 ** min(row[0], 16), MAX_RETRY_DELAY)
            self._db.execute(
                "UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ? WHERE id = ?",
                (_to_text(now + delay), message_id),
            )

    # Retention

    def prune(self, now: datetime) -> None:
        """Delete everything past RETENTION, except messages that were not sent."""
        limit = _to_text(now - RETENTION)
        with self.transaction():
            self._db.execute("DELETE FROM events WHERE created_at < ?", (limit,))
            self._db.execute("DELETE FROM alert_groups WHERE last_at < ?", (limit,))
            self._db.execute("DELETE FROM outbox WHERE sent_at < ?", (limit,))

    def _create_schema(self) -> None:
        with self.transaction():
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version > len(_MIGRATIONS):
                raise StoreError("the database was created by a newer version of the agent")
            if version < len(_MIGRATIONS):
                for script in _MIGRATIONS[version:]:
                    # Not executescript(): it would commit before running.
                    for statement in script.split(";"):
                        self._db.execute(statement)
                self._db.execute(f"PRAGMA user_version = {len(_MIGRATIONS)}")


def _to_text(time: datetime) -> str:
    """Fixed-width UTC text, so that text order is time order."""
    if time.tzinfo is None:
        raise ValueError("the time has no time zone")
    return time.astimezone(UTC).isoformat(timespec="microseconds")
