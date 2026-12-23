"""The only module that calls the Windows event log. It only reads."""

from collections.abc import Iterator

import pywintypes
import win32evtlog

from acessometro_agent.collectors.sources import Bookmark, LogUnavailableError, Source

_PAGE = 64
_TIMEOUT_MS = 5000
_REASONS = {5: "access denied", 15007: "not found"}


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
