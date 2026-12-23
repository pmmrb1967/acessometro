"""Turns detections into alerts: identical ones are counted instead of repeated."""

from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime

from acessometro_agent.config import Config
from acessometro_agent.rules.model import Detection, Level


@dataclass(frozen=True, slots=True)
class AlertGroup:
    key: str
    """Stable and unique, without personal data. A new key means a new alert to send."""
    rule: str
    level: Level
    computer: str
    subject: str
    first_at: datetime
    last_at: datetime
    count: int


def group(
    detections: Iterable[Detection], open_groups: Iterable[AlertGroup], config: Config
) -> list[AlertGroup]:
    """Return the groups that are new or whose count changed.

    `open_groups` are the stored groups that may still accept detections. The time counts
    from the first detection, so a long attack raises an alert again every 30 minutes.
    """
    latest: dict[tuple[str, str, str], AlertGroup] = {}
    for existing in sorted(open_groups, key=lambda g: g.first_at):
        latest[existing.computer, existing.rule, existing.subject] = existing

    changed: dict[str, AlertGroup] = {}
    for found in sorted(detections, key=lambda d: d.occurred_at):
        identity = (found.computer, found.rule, found.subject)
        current = latest.get(identity)
        # abs(): an event can be read after a later one from the same burst.
        if current is not None and abs(found.occurred_at - current.first_at) < config.group_window:
            updated = replace(
                current,
                last_at=max(current.last_at, found.occurred_at),
                count=current.count + 1,
            )
        else:
            updated = AlertGroup(
                key=f"{found.rule}:{found.event_uid}",
                rule=found.rule,
                level=found.level,
                computer=found.computer,
                subject=found.subject,
                first_at=found.occurred_at,
                last_at=found.occurred_at,
                count=1,
            )
        latest[identity] = updated
        changed[updated.key] = updated
    return list(changed.values())
