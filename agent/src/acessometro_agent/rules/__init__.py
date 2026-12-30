"""Detection rules: pure functions, no I/O, no clock.

The rules use only the time recorded in the events. The same events always give the same
result, and events read late, after the agent was stopped, still raise their alerts.
"""

from collections.abc import Iterable

from acessometro_agent.config import Config
from acessometro_agent.events import WindowsEvent
from acessometro_agent.rules.access import (
    access_rules,
    count_logins,
    is_browser_check,
    is_login,
)
from acessometro_agent.rules.changes import change_rules
from acessometro_agent.rules.grouping import AlertGroup, group
from acessometro_agent.rules.model import Detection, Level

__all__ = [
    "AlertGroup",
    "Detection",
    "Level",
    "count_logins",
    "evaluate",
    "group",
    "is_browser_check",
    "is_login",
]


def evaluate(
    new: Iterable[WindowsEvent], history: Iterable[WindowsEvent], config: Config
) -> list[Detection]:
    """Run all the rules. Only new events can fire.

    `history` holds the stored events of the last `config.history` before the new ones.
    It may include the new events too.
    """
    new_by_uid = {event.event_uid: event for event in new}
    by_uid = {event.event_uid: event for event in history} | new_by_uid
    events = sorted(by_uid.values(), key=lambda e: (e.created_at, e.record_id, e.event_uid))

    detections = [*access_rules(events, config), *change_rules(events)]
    fired = [d for d in detections if d.event_uid in new_by_uid]
    return sorted(fired, key=lambda d: d.occurred_at)
