"""Local SQLite database: events, send queue and one read bookmark per channel."""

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

RETENTION = timedelta(days=90)
FIRST_RETRY_DELAY = timedelta(seconds=5)
MAX_RETRY_DELAY = timedelta(minutes=15)

_SCHEMA_VERSION = 1
_SCHEMA = """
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

CREATE TABLE outbox (
    id INTEGER PRIMARY KEY,
    message_key TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    sent_at TEXT
) STRICT;
CREATE INDEX outbox_unsent ON outbox (id) WHERE sent_at IS NULL;
"""


class StoreError(RuntimeError):
    """The database cannot be used by this version of the agent."""


@dataclass(frozen=True, slots=True)
class QueuedMessage:
    id: int
    payload: str
    attempts: int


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
                    "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
        rows = self._db.execute(
            "SELECT event_uid, computer, channel, provider, event_id, record_id, created_at,"
            " fields, field_values FROM events ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (limit,),
        )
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
            for row in rows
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
        """Delete events and sent messages past RETENTION. Unsent messages always stay."""
        limit = _to_text(now - RETENTION)
        with self.transaction():
            self._db.execute("DELETE FROM events WHERE created_at < ?", (limit,))
            self._db.execute("DELETE FROM outbox WHERE sent_at < ?", (limit,))

    def _create_schema(self) -> None:
        with self.transaction():
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version > _SCHEMA_VERSION:
                raise StoreError("the database was created by a newer version of the agent")
            if version == 0:
                # Not executescript(): it would commit before running.
                for statement in _SCHEMA.split(";"):
                    self._db.execute(statement)
                self._db.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")


def _to_text(time: datetime) -> str:
    """Fixed-width UTC text, so that text order is time order."""
    if time.tzinfo is None:
        raise ValueError("the time has no time zone")
    return time.astimezone(UTC).isoformat(timespec="microseconds")
