"""The only module that calls the Windows event log. It only reads."""

import logging
from collections.abc import Callable, Iterator
from threading import Thread

import pywintypes
import win32event
import win32evtlog

from acessometro_agent.collectors.sources import Bookmark, LogUnavailableError, Source
from acessometro_agent.power import EVENT_ID, PROVIDER

_PAGE = 64
_TIMEOUT_MS = 5000
_CLOSE_SECONDS = 6
_POWER_QUERY = f"*[System[Provider[@Name='{PROVIDER}'] and EventID={EVENT_ID}]]"
_REASONS = {5: "access denied", 15007: "not found"}

_logger = logging.getLogger(__name__)


class WindowsLog:
    def newest(self, channel: str) -> str | None:
        return next(self._query(channel, "*", win32evtlog.EvtQueryReverseDirection, 1), None)

    def read(self, source: Source, after: Bookmark) -> Iterator[str]:
        query = source.query(after)
        return self._query(source.channel, query, win32evtlog.EvtQueryForwardDirection, _PAGE)

    def _query(self, channel: str, query: str, direction: int, page: int) -> Iterator[str]:
        try:
            result = win32evtlog.EvtQuery(
                channel, win32evtlog.EvtQueryChannelPath | direction, query, None
            )
            while events := win32evtlog.EvtNext(result, page, _TIMEOUT_MS, 0):
                for event in events:
                    yield win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
        except pywintypes.error as error:
            reason = _REASONS.get(error.winerror, f"Windows error {error.winerror}")
            raise LogUnavailableError(reason) from None


def newest_power_event() -> str | None:
    """The last change between screen on, screen off, sleep and off."""
    try:
        events = WindowsLog()._query(
            "System", _POWER_QUERY, win32evtlog.EvtQueryReverseDirection, 1
        )
        return next(events, None)
    except LogUnavailableError:
        return None


class PowerWatch:
    """Calls `tell`, in its own thread, as soon as Windows writes a change.

    Not with a callback of Windows: closing it during a call blocks the whole process.
    """

    def __init__(self, tell: Callable[[str], None]) -> None:
        self._tell = tell
        self._closed = False
        self._signal = win32event.CreateEvent(None, False, False, None)
        self._thread = Thread(target=self._run, name="power", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._closed = True
        win32event.SetEvent(self._signal)
        # A request may be under way. The thread does not stop the process from ending.
        self._thread.join(_CLOSE_SECONDS)

    def _run(self) -> None:
        try:
            events = win32evtlog.EvtSubscribe(
                "System",
                win32evtlog.EvtSubscribeToFutureEvents,
                SignalEvent=self._signal,
                Query=_POWER_QUERY,
            )
            while not self._closed:
                while not self._closed and (new := win32evtlog.EvtNext(events, 1, 0, 0)):
                    self._tell(win32evtlog.EvtRender(new[0], win32evtlog.EvtRenderEventXml))
                if not self._closed:
                    # Windows gives the signal only after everything was read.
                    win32event.WaitForSingleObject(self._signal, win32event.INFINITE)
        except pywintypes.error as error:
            # The PC will not look asleep: false alarms, but no hidden silence.
            _logger.error("the sleep of this PC cannot be followed (error %d)", error.winerror)
