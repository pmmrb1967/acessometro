from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from acessometro_agent.events import WindowsEvent


class Level(StrEnum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True, slots=True)
class Detection:
    rule: str
    level: Level
    computer: str
    occurred_at: datetime
    event_uid: str
    """The event that fired the rule."""
    subject: str
    """Detections of one rule with the same subject are identical, so they are grouped.
    It can hold personal data: use it only on this PC, never in a message."""


def detection(rule: str, level: Level, event: WindowsEvent, subject: str = "") -> Detection:
    return Detection(
        rule=rule,
        level=level,
        computer=event.computer,
        occurred_at=event.created_at,
        event_uid=event.event_uid,
        subject=subject,
    )
