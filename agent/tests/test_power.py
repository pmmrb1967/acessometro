import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from acessometro_agent.events import parse_event
from acessometro_agent.power import EVENT_ID, PROVIDER, Power, State

SLEEP = (Path(__file__).parent / "fixtures/power-566-sleep.xml").read_text(encoding="utf-8")
START = datetime(2026, 1, 15, 22, tzinfo=UTC)
AWAKE, SCREEN_OFF, SLEEPING, SHUTDOWN = State


def change(session: int, seconds: float = 0) -> str:
    """Event 566, with the power session that begins."""
    time = (START + timedelta(seconds=seconds)).isoformat(timespec="microseconds")
    return SLEEP.replace('"NextSessionType">2<', f'"NextSessionType">{session}<').replace(
        "2026-01-15T22:00:00.0000000Z", time.replace("+00:00", "Z")
    )


@pytest.fixture
def told() -> list[State]:
    return []


@pytest.fixture
def power(told: list[State]) -> Power:
    made = Power(lambda: START)
    made.announce = lambda: told.append(made.state)
    return made


def states(power: Power, *sessions: int) -> list[State]:
    result = []
    for session in sessions:
        power.changed(change(session))
        result.append(power.state)
    return result


def test_the_fixture_is_the_event_that_is_watched() -> None:
    event = parse_event(SLEEP)
    assert (event.provider, event.event_id) == (PROVIDER, EVENT_ID)


# Sequences recorded on 2026-12-30 and 2026-12-31


def test_a_night(power: Power, told: list[State]) -> None:
    # Screen off, sleep, and the user comes back.
    assert states(power, 1, 2, 0) == [SCREEN_OFF, SLEEPING, AWAKE]
    # Sleep, 5 seconds awake with the screen off, and sleep again.
    assert states(power, 1, 2, 1, 2) == [SCREEN_OFF, SLEEPING, SLEEPING, SLEEPING]
    # Hibernation, with a late notice, and the next morning.
    power.suspended()
    assert states(power, 3) == [SLEEPING]
    power.resumed()
    assert states(power, 1, 0) == [SLEEPING, AWAKE]
    assert set(told) == {SLEEPING}


def test_shut_down_with_fast_startup(power: Power, told: list[State]) -> None:
    power.suspended()
    assert power.state is SHUTDOWN
    assert told == [SHUTDOWN]
    assert states(power, 3) == [SHUTDOWN]
    power.resumed()
    assert power.state is AWAKE
    assert states(power, 1, 0) == [SCREEN_OFF, AWAKE]


def test_nothing_changes_the_state_after_a_shutdown_begins(power: Power, told: list[State]) -> None:
    power.changed(change(2))
    power.shutting_down()
    assert told == [SLEEPING, SHUTDOWN]
    assert states(power, 1, 0) == [SHUTDOWN, SHUTDOWN]


def test_the_screen_is_not_announced(power: Power, told: list[State]) -> None:
    assert states(power, 1, 0, 1, 0) == [SCREEN_OFF, AWAKE, SCREEN_OFF, AWAKE]
    assert told == []


def test_ignores_what_it_does_not_know(power: Power) -> None:
    power.changed("<broken")
    power.changed(change(7))
    power.changed(SLEEP.replace("NextSessionType", "Other"))
    assert power.state is AWAKE


# An event that Windows did not tell about


def test_finds_that_the_screen_went_on(power: Power) -> None:
    power.changed(change(2, 10))
    power.newest = lambda: change(2, 10)
    power.check()
    assert power.state is SLEEPING
    power.newest = lambda: change(0, 20)
    power.check()
    assert power.state is AWAKE


def test_an_event_from_before_the_shutdown_does_not_undo_it(power: Power) -> None:
    power.suspended()
    # Windows gives the notice before it writes the event.
    power.newest = lambda: change(0, -60)
    power.check()
    assert power.state is SHUTDOWN


@pytest.mark.parametrize("newest", [None, "<broken"])
def test_nothing_useful_in_the_log(power: Power, newest: str | None) -> None:
    power.changed(change(2))
    power.newest = lambda: newest
    power.check()
    assert power.state is SLEEPING


# Windows


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows event log")
def test_windows_gives_the_power_events(monkeypatch: pytest.MonkeyPatch) -> None:
    import win32evtlog

    from acessometro_agent.collectors.windows_log import PowerWatch, newest_power_event

    newest = newest_power_event()
    if newest is None:
        pytest.skip("this PC has no event 566")
    assert parse_event(newest).fields["NextSessionType"] in {"0", "1", "2", "3"}

    # The same subscription, but starting with the events that already exist.
    oldest = win32evtlog.EvtSubscribeStartAtOldestRecord
    monkeypatch.setattr(win32evtlog, "EvtSubscribeToFutureEvents", oldest)
    received: list[str] = []
    arrived = threading.Event()

    def tell(xml: str) -> None:
        received.append(xml)
        arrived.set()

    watch = PowerWatch(tell)
    assert arrived.wait(5)
    # While events are still arriving.
    watch.close()
    assert not watch._thread.is_alive()
    event = parse_event(received[0])
    assert (event.provider, event.event_id) == (PROVIDER, EVENT_ID)


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows event log")
def test_the_agent_goes_on_if_windows_refuses(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from acessometro_agent.collectors import windows_log

    monkeypatch.setattr(windows_log, "_POWER_QUERY", "not a query")
    watch = windows_log.PowerWatch(lambda xml: None)
    watch._thread.join(5)
    watch.close()
    assert windows_log.newest_power_event() is None
    assert "cannot be followed" in caplog.text
