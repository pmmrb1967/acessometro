"""The daily summary: one message a day, which also shows that the agent is alive."""

import json
from collections import Counter
from datetime import datetime, time, timedelta

from acessometro_agent.rules import count_logins
from acessometro_agent.store import Store

_TIME = time(9)
# Kept with the read bookmarks: it is the point up to which everything was reported.
_BOOKMARK = "daily-summary"
_INFO_RULE = "R10"


def queue_summary(store: Store, computer: str, now: datetime) -> None:
    """Queue the summary if 09:00 has passed since the last one. Call it every cycle.

    If the PC was off at 09:00, one summary covers all the time since the last one.
    """
    saved = store.bookmark(_BOOKMARK)
    if saved is None:
        with store.transaction():
            store.mark_reported()
            store.set_bookmark(_BOOKMARK, now.isoformat())
        return

    start = datetime.fromisoformat(saved)
    if start > now:
        # The clock was set back. Waiting for the old time could take months.
        store.set_bookmark(_BOOKMARK, now.isoformat())
        return
    due = _latest(_TIME, now)
    if start >= due:
        return

    with store.transaction():
        counts: Counter[str] = Counter()
        for rule, count in store.unreported_alerts():
            counts[rule] += count
        payload = {
            "kind": "summary",
            "computer": computer,
            "start": start.isoformat(),
            "end": now.isoformat(),
            "alerts": {rule: counts[rule] for rule in counts if rule != _INFO_RULE},
            "logins": count_logins(store.unreported_events()),
            "services": counts[_INFO_RULE],
            "unread": [s.channel for s in store.channel_statuses() if s.error is not None],
        }
        # False if the clock was corrected and today's summary exists: keep the counts.
        if store.enqueue(f"summary:{due.date().isoformat()}", json.dumps(payload), now):
            store.mark_reported()
        store.set_bookmark(_BOOKMARK, now.isoformat())


def _latest(at: time, now: datetime) -> datetime:
    """The last time the clock of this PC showed this time."""
    today = now.astimezone().date()
    # astimezone() on a time without zone applies the summer time of that day.
    latest = datetime.combine(today, at).astimezone()
    if latest > now:
        latest = datetime.combine(today - timedelta(days=1), at).astimezone()
    return latest
