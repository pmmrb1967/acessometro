"""Tells on Telegram when the cloud stops answering: without it nobody notices silence.

Each side watches the other, see docs/decisions/0009-phase-2-design.md.
"""

import json
from collections.abc import Callable
from datetime import datetime, timedelta

from acessometro_agent.power import Power, State
from acessometro_agent.store import Store

LIMIT = timedelta(minutes=30)
# The loop runs every 10 s. After a longer gap the PC was asleep or off, or the clock changed.
_MAX_GAP = timedelta(minutes=3)
# Kept with the read bookmarks: since when the cloud is lost. Empty if it answers.
_BOOKMARK = "cloud-lost"


class CloudWatch:
    def __init__(
        self, store: Store, power: Power, has_network: Callable[[], bool], computer: str
    ) -> None:
        self._store = store
        self._power = power
        self._has_network = has_network
        self._computer = computer
        self._since: datetime | None = None
        self._last_cycle: datetime | None = None

    def check(self, now: datetime, answered: bool | None) -> None:
        """Call it every cycle. `answered` is None if nothing was sent to the cloud."""
        running = self._last_cycle is not None and (
            self._last_cycle <= now <= self._last_cycle + _MAX_GAP
        )
        self._last_cycle = now
        if not running or self._power.state in (State.SLEEPING, State.SHUTDOWN):
            self._since = None
        if answered is None:
            return
        lost = self._store.bookmark(_BOOKMARK)
        if answered:
            self._since = None
            if lost:
                self._tell("cloud-back", lost, "", now)
            return
        if lost or self._power.state in (State.SLEEPING, State.SHUTDOWN):
            return
        if not self._has_network():
            # Then the cloud is not to blame.
            self._since = None
            return
        if self._since is None:
            self._since = now
        elif now - self._since >= LIMIT:
            since = self._since.isoformat()
            self._tell("cloud-lost", since, since, now)

    def _tell(self, kind: str, since: str, bookmark: str, now: datetime) -> None:
        payload = {
            "kind": kind,
            "computer": self._computer,
            "since": since,
            "at": now.isoformat(),
        }
        with self._store.transaction():
            self._store.enqueue(f"{kind}:{since}", json.dumps(payload), now)
            self._store.set_bookmark(_BOOKMARK, bookmark)
