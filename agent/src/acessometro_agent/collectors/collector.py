"""Reads each channel, runs the rules and saves the result."""

import json
import logging
import sqlite3
from collections.abc import Sequence
from datetime import datetime
from itertools import batched

from acessometro_agent.collectors.sources import (
    SOURCES,
    Bookmark,
    EventLog,
    LogUnavailableError,
    Source,
)
from acessometro_agent.config import Config
from acessometro_agent.events import EventParseError, WindowsEvent, parse_event
from acessometro_agent.rules import AlertGroup, Level, evaluate, group, is_login
from acessometro_agent.store import Store

PAGE_SIZE = 500

_logger = logging.getLogger(__name__)


class Collector:
    def __init__(self, log: EventLog, store: Store, config: Config) -> None:
        self._log = log
        self._store = store
        self._config = config
        self._errors: dict[str, str | None] = {}

    def collect(self, now: datetime) -> None:
        """Read every channel once. A channel that fails does not stop the others."""
        for source in SOURCES:
            error = None
            try:
                self._collect(source, now)
            except LogUnavailableError as unavailable:
                error = str(unavailable)
            except sqlite3.Error as failure:
                # Nothing was saved, so the next cycle reads the same events again.
                error = f"could not save ({type(failure).__name__})"
            self._report(source.channel, now, error)

    def _collect(self, source: Source, now: datetime) -> None:
        newest_xml = self._log.newest(source.channel)
        newest = None if newest_xml is None else _parse(newest_xml)
        saved = self._store.bookmark(source.channel)
        if saved is None:
            if newest_xml is not None and newest is None:
                raise LogUnavailableError("the newest event is unreadable")
            # First run: nothing that happened before now raises an alert.
            start = Bookmark(0 if newest is None else newest.record_id, now)
            self._store.set_bookmark(source.channel, start.to_text())
            return

        after = Bookmark.from_text(saved)
        if newest_xml is None or (
            newest is not None
            and newest.record_id == after.record_id
            and newest.created_at <= after.created_at
        ):
            return  # nothing was written since the last reading

        unreadable = 0
        for page in batched(self._log.read(source, after), PAGE_SIZE):
            events = [_parse(xml) for xml in page]
            unreadable += events.count(None)
            with self._store.transaction():
                self._process([e for e in events if e is not None and _is_wanted(e)], now)
        if unreadable:
            _logger.warning("%s: %d unreadable events were skipped", source.channel, unreadable)
        # Last, so that a failure above makes the next cycle read from the same point.
        # Events that arrived meanwhile are read again and ignored by the store.
        if newest is not None:
            reached = Bookmark(newest.record_id, newest.created_at)
            self._store.set_bookmark(source.channel, reached.to_text())

    def _process(self, events: Sequence[WindowsEvent], now: datetime) -> None:
        """Save new events with their alerts. Runs inside one transaction."""
        new = self._store.add_events(events)
        if not new:
            return
        first = min(event.created_at for event in new)
        last = max(event.created_at for event in new)
        history = self._store.events_between(first - self._config.history, last)
        detections = evaluate(new, history, self._config)

        window = self._config.group_window
        open_groups = self._store.groups_between(first - window, last + window)
        for changed in group(detections, open_groups, self._config):
            self._store.save_group(changed)
            # The key ignores groups that were already queued. Info goes in the summary.
            if changed.level is not Level.INFO:
                self._store.enqueue(changed.key, _message(changed), now)

    def _report(self, channel: str, now: datetime, error: str | None) -> None:
        if self._errors.get(channel) != error:
            if error is None:
                _logger.info("%s: reading again", channel)
            else:
                _logger.error("%s: %s", channel, error)
            self._errors[channel] = error
        try:
            self._store.set_channel_status(channel, now, error)
        except sqlite3.Error:
            _logger.error("%s: could not save the status", channel)


def _parse(xml: str) -> WindowsEvent | None:
    try:
        return parse_event(xml)
    except EventParseError:
        return None


def _is_wanted(event: WindowsEvent) -> bool:
    """Services sign in all the time. Only logins by people are kept."""
    return event.event_id != 4624 or is_login(event)


def _message(alert: AlertGroup) -> str:
    """The minimum: type, device and time. Never the subject."""
    return json.dumps(
        {
            "rule": alert.rule,
            "level": alert.level.value,
            "computer": alert.computer,
            "occurred_at": alert.first_at.isoformat(),
        }
    )
