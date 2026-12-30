"""Decides when to report to the cloud and what is still to be sent."""

import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from acessometro_agent.cloud.client import (
    Cloud,
    CloudError,
    InvalidReportError,
    RefusedError,
    WrongClockError,
)
from acessometro_agent.cloud.report import MAX_ITEMS, State, is_reported, report_body
from acessometro_agent.cloud.signing import Identity, sign
from acessometro_agent.events import WindowsEvent
from acessometro_agent.rules import AlertGroup
from acessometro_agent.store import Store

EVERY = timedelta(minutes=5)
_FIRST_WAIT = timedelta(seconds=10)
_MAX_WAIT = timedelta(minutes=5)
_REFUSED_WAIT = timedelta(minutes=15)
# Windows gives little time to stop.
_SHUTDOWN_TIMEOUT = 2.0
# Finding what the cloud does not accept takes many requests. The rest waits for the next cycle.
_REQUESTS_PER_CYCLE = 20
# Kept with the read bookmarks: from this moment on, everything goes to the cloud.
_BOOKMARK = "cloud"

_logger = logging.getLogger(__name__)

type _Item = AlertGroup | WindowsEvent


class _BudgetError(Exception):
    """Too many requests in one cycle."""


class Reporter:
    def __init__(self, store: Store, cloud: Cloud, identity: Identity, version: str) -> None:
        self._store = store
        self._cloud = cloud
        self._identity = identity
        self._version = version
        self._last_ok: datetime | None = None
        self._more = False
        self._failures = 0
        self._paused_at: datetime | None = None
        self._pause = timedelta(0)
        self._error: str | None = None
        self._clock_error = timedelta(0)
        self._requests = 0
        self._now = datetime.min.replace(tzinfo=UTC)

    def start(self, now: datetime) -> None:
        """The history from before the first use stays on the PC."""
        with self._store.transaction():
            if self._store.bookmark(_BOOKMARK) is None:
                self._store.skip_history_for_cloud()
                self._store.set_bookmark(_BOOKMARK, now.isoformat())

    def report_due(self, now: datetime) -> None:
        """Report every 5 minutes, or at once if there are alerts. Never raises CloudError."""
        # "<=": if the clock was set back, the pause no longer makes sense.
        if self._paused_at is not None and self._paused_at <= now < self._paused_at + self._pause:
            return
        self._paused_at = None

        alerts = self._store.alerts_for_cloud(MAX_ITEMS)
        regular = self._last_ok is None or not self._last_ok <= now < self._last_ok + EVERY
        if not (alerts or regular or self._more):
            return

        waiting = self._store.events_for_cloud(MAX_ITEMS)
        events = [event for event in waiting if is_reported(event)]
        self._store.mark_events_for_cloud([event for event in waiting if not is_reported(event)])

        self._now, self._requests = now, 0
        try:
            self._deliver([*alerts, *events])
        except _BudgetError:
            self._more = True
            return
        except InvalidReportError:
            # Even without items: this version of the agent and the cloud do not match.
            self._wait(_REFUSED_WAIT, _REFUSED_WAIT, "the cloud does not accept these reports")
            return
        except RefusedError as error:
            self._wait(_REFUSED_WAIT, _REFUSED_WAIT, str(error))
            return
        except CloudError as error:
            self._wait(_FIRST_WAIT, _MAX_WAIT, str(error))
            return
        self._last_ok = now
        self._failures = 0
        self._more = MAX_ITEMS in (len(alerts), len(waiting))
        self._log_change(None)

    def shutdown(self, now: datetime) -> None:
        """Tell the cloud that the silence to come is expected. One attempt only."""
        self._now, self._requests = now, 0
        try:
            self._send([], State.SHUTDOWN, _SHUTDOWN_TIMEOUT)
        except (CloudError, InvalidReportError, WrongClockError):
            _logger.warning("Cloud: the shutdown could not be announced")

    def _deliver(self, items: Sequence[_Item]) -> None:
        """Send all the items, except those that the cloud does not accept."""
        try:
            self._send_on_time(items)
        except InvalidReportError:
            if not items:
                raise
            # If an empty report is refused too, the items are not to blame: keep them.
            self._send_on_time([])
            self._split(items)
        else:
            self._mark(items)

    def _split(self, items: Sequence[_Item]) -> None:
        """These items were refused together. Find which ones are to blame."""
        if len(items) == 1:
            item = items[0]
            what = (
                item.rule
                if isinstance(item, AlertGroup)
                else f"event {item.event_id} of {item.provider}"
            )
            _logger.error("Cloud: did not accept %s. It stays only on this PC", what)
            self._mark(items)
            return
        middle = len(items) // 2
        for half in (items[:middle], items[middle:]):
            try:
                self._send_on_time(half)
            except InvalidReportError:
                self._split(half)
            else:
                self._mark(half)

    def _send_on_time(self, items: Sequence[_Item]) -> None:
        """Send, and if the clock of the PC is wrong, use the time of the cloud to sign."""
        try:
            self._send(items)
        except WrongClockError as error:
            self._clock_error = error.server_time - self._now
            seconds = self._clock_error.total_seconds()
            _logger.warning("Cloud: the clock of this PC is wrong by %.0f s", -seconds)
            try:
                self._send(items)
            except WrongClockError:
                raise CloudError("failed (the clock does not match)") from None

    def _send(self, items: Sequence[_Item], state: State = State.AWAKE, timeout: float = 5) -> None:
        if self._requests >= _REQUESTS_PER_CYCLE:
            raise _BudgetError
        self._requests += 1
        body = report_body(
            state,
            self._version,
            self._store.unsent_count(),
            [s.channel for s in self._store.channel_statuses() if s.error is not None],
            [item for item in items if isinstance(item, AlertGroup)],
            [item for item in items if isinstance(item, WindowsEvent)],
        )
        headers = sign(self._identity, body, self._now + self._clock_error)
        self._cloud.send(body, headers, timeout)

    def _mark(self, items: Sequence[_Item]) -> None:
        with self._store.transaction():
            self._store.mark_alerts_for_cloud([i for i in items if isinstance(i, AlertGroup)])
            self._store.mark_events_for_cloud([i for i in items if isinstance(i, WindowsEvent)])

    def _wait(self, first: timedelta, maximum: timedelta, error: str) -> None:
        self._paused_at = self._now
        self._pause = min(first * 2 ** min(self._failures, 16), maximum)
        self._failures += 1
        self._log_change(error)

    def _log_change(self, error: str | None) -> None:
        """Log changes only, not every attempt."""
        if error == self._error:
            return
        if error is None:
            _logger.info("Cloud: reporting again")
        else:
            _logger.error("Cloud: %s", error)
        self._error = error
