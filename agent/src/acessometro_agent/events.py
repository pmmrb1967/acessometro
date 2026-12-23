"""Turns the XML of a Windows event into a typed event. No I/O, no Windows calls."""

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType

# Windows limits an event to 64 KB. XML escaping makes the text longer.
MAX_XML_CHARS = 256 * 1024

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
# Characters that XML 1.0 forbids, raw or as a number such as "&#x1;".
_FORBIDDEN = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_REFERENCE = re.compile("&#(?:x([0-9A-Fa-f]{1,8})|([0-9]{1,10}));")
_REPLACEMENT = "\ufffd"
_MAX_EVENT_ID = 2**16 - 1
_MAX_RECORD_ID = 2**63 - 1  # the largest integer SQLite can store


class EventParseError(ValueError):
    """The XML is not a usable event. The message never includes event content."""


@dataclass(frozen=True, slots=True)
class WindowsEvent:
    event_uid: str
    computer: str
    channel: str
    provider: str
    event_id: int
    record_id: int
    created_at: datetime
    """UTC, with microseconds. Windows records one digit more, which is dropped."""
    fields: Mapping[str, str]
    """Named values, exactly as recorded (some have trailing spaces)."""
    values: tuple[str, ...]
    """Unnamed values by position, used by providers such as chromoting."""


def parse_event(xml: str) -> WindowsEvent:
    """Parse one event. Raises EventParseError if it is malformed or too large."""
    if len(xml) > MAX_XML_CHARS:
        raise EventParseError("event XML is too large")
    # Windows never writes one. Text inside an event has "<" escaped, so it cannot match.
    if "<!DOCTYPE" in xml:
        raise EventParseError("event XML has a document type")
    try:
        root = ET.fromstring(_allowed_characters(xml))  # noqa: S314 - size limited, no document type
    except (ET.ParseError, ValueError):
        # "from None": the original error can quote the content.
        raise EventParseError("event XML is malformed") from None

    system = root.find(f"{_NS}System")
    if root.tag != f"{_NS}Event" or system is None:
        raise EventParseError("not a Windows event")

    computer = _text(system, "Computer")
    channel = _text(system, "Channel")
    record_id = _number(system, "EventRecordID", _MAX_RECORD_ID)
    created_at = _time(_attribute(system, "TimeCreated", "SystemTime"))
    fields, values = _data(root)
    return WindowsEvent(
        event_uid=_event_uid(computer, channel, record_id, created_at),
        computer=computer,
        channel=channel,
        provider=_attribute(system, "Provider", "Name"),
        event_id=_number(system, "EventID", _MAX_EVENT_ID),
        record_id=record_id,
        created_at=created_at,
        fields=MappingProxyType(fields),
        values=values,
    )


def _allowed_characters(xml: str) -> str:
    """Replace what XML forbids. Otherwise a user name with such a character, chosen by an
    attacker, would make the event unreadable and hide it from the rules."""

    def reference(match: re.Match[str]) -> str:
        number = int(match[1], 16) if match[1] else int(match[2])
        allowed = number <= 0x10FFFF and not _FORBIDDEN.match(chr(number))
        return match[0] if allowed else _REPLACEMENT

    return _REFERENCE.sub(reference, _FORBIDDEN.sub(_REPLACEMENT, xml))


def _event_uid(computer: str, channel: str, record_id: int, created_at: datetime) -> str:
    # The creation time is needed because record numbers restart when a log is cleared.
    # JSON keeps the parts apart. Changing this format would duplicate stored events.
    parts = [computer, channel, record_id, created_at.isoformat(timespec="microseconds")]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _data(root: ET.Element) -> tuple[dict[str, str], tuple[str, ...]]:
    """Read EventData (named or unnamed values) or UserData (one element per value)."""
    pairs: list[tuple[str | None, str]] = []
    event_data = root.find(f"{_NS}EventData")
    if event_data is not None:
        pairs += [(d.get("Name"), d.text or "") for d in event_data.findall(f"{_NS}Data")]
    user_data = root.find(f"{_NS}UserData")
    if user_data is not None:
        # The provider chooses the wrapper element and its namespace.
        pairs += [
            (e.tag.rpartition("}")[2], e.text or "") for wrapper in user_data for e in wrapper
        ]

    fields: dict[str, str] = {}
    for name, value in pairs:
        if name is not None:
            # A few providers repeat a name. The first value wins, so the event is not lost.
            fields.setdefault(name, value)
    return fields, tuple(value for name, value in pairs if name is None)


def _text(system: ET.Element, tag: str) -> str:
    text = system.findtext(f"{_NS}{tag}")
    if not text:
        raise EventParseError(f"event has no {tag}")
    return text


def _attribute(system: ET.Element, tag: str, name: str) -> str:
    element = system.find(f"{_NS}{tag}")
    value = None if element is None else element.get(name)
    if not value:
        raise EventParseError(f"event has no {tag} {name}")
    return value


def _number(system: ET.Element, tag: str, maximum: int) -> int:
    text = _text(system, tag)
    if text.isascii() and text.isdigit() and len(text) <= len(str(maximum)):
        number = int(text)
        if number <= maximum:
            return number
    raise EventParseError(f"event has an invalid {tag}")


def _time(text: str) -> datetime:
    try:
        time = datetime.fromisoformat(text)
        if time.tzinfo is not None:
            return time.astimezone(UTC)
    except (ValueError, OverflowError):
        pass
    raise EventParseError("event has an invalid creation time")
