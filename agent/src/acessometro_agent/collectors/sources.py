"""Which events are read from each channel, and from what point."""

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol, Self


class LogUnavailableError(Exception):
    """A channel cannot be read. The message is short and has no event content."""


@dataclass(frozen=True, slots=True)
class Bookmark:
    """The newest event of a channel that was already read."""

    record_id: int
    created_at: datetime

    def to_text(self) -> str:
        return json.dumps([self.record_id, self.created_at.isoformat()])

    @classmethod
    def from_text(cls, text: str) -> Self:
        record_id, created_at = json.loads(text)
        return cls(record_id, datetime.fromisoformat(created_at))


@dataclass(frozen=True, slots=True)
class Source:
    channel: str
    events: Mapping[str, tuple[int, ...]]
    """Event IDs by provider."""

    def query(self, after: Bookmark) -> str:
        """XPath for the wanted events that are newer than the bookmark.

        Either the number or the time is enough. Numbers can restart when a log is cleared,
        and the clock can be set back. Events read twice are ignored by the store.
        """
        wanted = " or ".join(
            f"(Provider[@Name='{provider}'] and ({' or '.join(f'EventID={i}' for i in ids)}))"
            for provider, ids in self.events.items()
        )
        # Windows compares milliseconds. Rounding up leaves out the bookmarked event.
        time = after.created_at.astimezone(UTC) + timedelta(microseconds=999)
        text = time.replace(tzinfo=None).isoformat(timespec="milliseconds")
        newer = f"EventRecordID>{after.record_id} or TimeCreated[@SystemTime>'{text}Z']"
        return f"*[System[({wanted}) and ({newer})]]"


class EventLog(Protocol):
    def newest(self, channel: str) -> str | None:
        """XML of the newest event of any kind, or None if the channel is empty."""

    def read(self, source: Source, after: Bookmark) -> Iterator[str]:
        """XML of the wanted events after the bookmark, oldest first."""


_SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager"
_DEFENDER = "Microsoft-Windows-Windows Defender"
_FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security"

# From the event table in planning/PLAN.md, without sleep and shutdown (Phase 2).
SOURCES = (
    Source(
        "Security",
        {
            "Microsoft-Windows-Security-Auditing": (4624, 4625, 4720, 4726, 4732, 4740),
            "Microsoft-Windows-Eventlog": (1102,),
        },
    ),
    Source("System", {"Service Control Manager": (7045,)}),
    Source("Application", {"chromoting": (1, 2, 3)}),
    Source(f"{_SESSIONS}/Operational", {_SESSIONS: (21, 24, 25)}),
    Source(f"{_DEFENDER}/Operational", {_DEFENDER: (1116, 5001)}),
    Source(f"{_FIREWALL}/Firewall", {_FIREWALL: (2003, 2082)}),
)
