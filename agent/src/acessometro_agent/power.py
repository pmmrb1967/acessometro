"""Is the PC awake, with the screen off, sleeping or off? No I/O, no Windows calls.

Why these signals: docs/decisions/0009-phase-2-design.md, "How a PC with Modern Standby
sleeps".
"""

from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from threading import Lock

from acessometro_agent.events import EventParseError, parse_event

# Written each time the power session changes. NextSessionType says to what.
PROVIDER = "Microsoft-Windows-Kernel-Power"
EVENT_ID = 566
_SCREEN_ON, _SCREEN_OFF, _SLEEP, _OFF = "0", "1", "2", "3"


class State(StrEnum):
    AWAKE = "awake"
    SCREEN_OFF = "screen_off"
    SLEEPING = "sleeping"
    SHUTDOWN = "shutdown"


# With these, silence is expected. There may be only a second to say so.
_SILENT = (State.SLEEPING, State.SHUTDOWN)


def next_state(state: State, session: str | None) -> State:
    if session == _SCREEN_ON:
        return State.AWAKE
    if session == _SLEEP:
        return State.SLEEPING
    if session == _OFF and state is not State.SLEEPING:
        return State.SHUTDOWN
    if session == _SCREEN_OFF and state is State.AWAKE:
        # Not after sleeping: Windows wakes up many times in a night, and may have no
        # network when it sleeps again. Only the screen going on ends the sleep.
        return State.SCREEN_OFF
    return state


class Power:
    """The state now. Windows tells it from several threads."""

    def __init__(self, clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._clock = clock
        self._lock = Lock()
        self._state = State.AWAKE
        self._since = clock()
        self._ending = False
        # Set by who uses the state.
        self.announce: Callable[[], None] = lambda: None
        self.newest: Callable[[], str | None] = lambda: None

    @property
    def state(self) -> State:
        with self._lock:
            return self._state

    def changed(self, xml: str) -> None:
        """Windows wrote event 566."""
        try:
            event = parse_event(xml)
        except EventParseError:
            return
        self._change(event.fields.get("NextSessionType"), event.created_at)

    def shutting_down(self) -> None:
        """Windows is shutting down or restarting. Nothing changes the state after this.

        Returns only after the announcement: the network stops soon after.
        """
        self._change(None, self._clock(), ending=True)

    def suspended(self) -> None:
        """Windows is suspending: a shutdown with Fast Startup, or hibernation.

        Returns only after the announcement, because Windows waits for the answer.
        """
        self._change(_OFF, self._clock())

    def resumed(self) -> None:
        """A PC without Modern Standby writes no event 566 when it comes back."""
        if self.state is State.SHUTDOWN:
            self._change(_SCREEN_ON, self._clock())

    def check(self) -> None:
        """Look at the last event, in case Windows did not tell about it.

        Being wrong about sleeping would hide a stopped agent for a long time.
        """
        with self._lock:
            state, since = self._state, self._since
        if state is State.AWAKE:
            return
        xml = self.newest()
        if xml is None:
            return
        try:
            event = parse_event(xml)
        except EventParseError:
            return
        if event.created_at > since:
            self._change(event.fields.get("NextSessionType"), event.created_at)

    def _change(self, session: str | None, at: datetime, ending: bool = False) -> None:
        with self._lock:
            self._ending = self._ending or ending
            state = State.SHUTDOWN if self._ending else next_state(self._state, session)
            if state is not self._state:
                self._state, self._since = state, at
        if state in _SILENT:
            self.announce()
