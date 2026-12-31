import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from acessometro_agent import runner
from acessometro_agent.cloud.client import Cloud
from acessometro_agent.cloud.reporter import Reporter
from acessometro_agent.cloud.signing import new_identity
from acessometro_agent.cloud.watch import CloudWatch
from acessometro_agent.notifiers.sender import _text_of
from acessometro_agent.power import Power
from acessometro_agent.store import Store

NOW = datetime(2026, 1, 15, 12, tzinfo=UTC)
CYCLE = timedelta(seconds=10)
MINUTE = timedelta(minutes=1)


class World:
    """The agent, the cloud and the network, with a clock of its own."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.now = NOW
        self.cloud: int | None = 200
        self.network = True
        self.probes = 0
        self.power = Power(lambda: self.now)
        self.start_agent()

    def start_agent(self) -> None:
        client = Cloud("https://ingest.example.com", httpx.MockTransport(self._answer))
        identity = new_identity("https://ingest.example.com")
        self.reporter = Reporter(
            self.store, client, identity, "0.1.0", self.power, lambda: self.now
        )
        self.reporter.start(self.now)
        self.watch = CloudWatch(self.store, self.power, self._has_network, "TEST-PC")

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if not self.network or self.cloud is None:
            raise httpx.ConnectError("x")
        return httpx.Response(self.cloud, json={})

    def _has_network(self) -> bool:
        self.probes += 1
        return self.network

    def run(self, minutes: float) -> None:
        end = self.now + minutes * MINUTE
        while self.now < end:
            self.watch.check(self.now, self.reporter.report_due(self.now))
            self.now += CYCLE

    @property
    def messages(self) -> list[str]:
        return [json.loads(m.payload)["kind"] for m in self.store.due(self.now, 100)]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    with Store(tmp_path / "agent.db") as store:
        yield World(store)


@pytest.mark.parametrize("cloud", [None, 500, 400, 401, 404])
def test_tells_once_when_the_cloud_is_lost_and_once_when_it_returns(
    world: World, cloud: int | None
) -> None:
    world.run(10)
    world.cloud = cloud
    world.run(29)
    assert world.messages == []
    # The next report can take 5 minutes, and the failures come at most 15 minutes apart.
    world.run(22)
    assert world.messages == ["cloud-lost"]
    world.run(300)
    assert world.messages == ["cloud-lost"]
    world.cloud = 200
    world.run(60)
    assert world.messages == ["cloud-lost", "cloud-back"]


def test_tells_again_if_it_is_lost_again(world: World) -> None:
    for _ in range(2):
        world.cloud = None
        world.run(45)
        world.cloud = 200
        world.run(20)
    assert world.messages == ["cloud-lost", "cloud-back"] * 2


def test_says_nothing_without_network(world: World) -> None:
    world.network = False
    world.run(300)
    world.network = True
    world.run(30)
    assert world.messages == []


def test_the_time_without_network_does_not_count(world: World) -> None:
    world.cloud = None
    world.run(20)
    world.network = False
    world.run(20)
    world.network = True
    world.run(20)
    assert world.messages == []
    world.run(20)
    assert world.messages == ["cloud-lost"]


def test_the_time_asleep_or_off_does_not_count(world: World) -> None:
    world.cloud = None
    world.run(20)
    world.now += 8 * 60 * MINUTE
    world.run(20)
    assert world.messages == []
    # Asleep, but Windows lets the agent run.
    world.power.suspended()
    world.run(60)
    assert world.messages == []


def test_a_short_failure_is_not_told(world: World) -> None:
    for _ in range(5):
        world.cloud = None
        world.run(20)
        world.cloud = 200
        world.run(10)
    assert world.messages == []


def test_a_restart_does_not_repeat_nor_forget(world: World) -> None:
    world.cloud = None
    world.run(45)
    world.start_agent()
    world.run(60)
    assert world.messages == ["cloud-lost"]
    world.start_agent()
    world.cloud = 200
    world.run(1)
    assert world.messages == ["cloud-lost", "cloud-back"]


def test_does_not_ask_telegram_in_every_cycle(world: World) -> None:
    world.run(60)
    assert world.probes == 0
    world.cloud = None
    world.run(300)
    assert world.probes < 20


def test_the_messages(world: World) -> None:
    world.cloud = None
    world.run(45)
    world.cloud = 200
    world.run(10)
    lost, back = [m.payload for m in world.store.due(world.now, 100)]
    since = NOW.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    assert _text_of(lost, datetime.fromisoformat(json.loads(lost)["at"])).splitlines() == [
        "\u26a0\ufe0f WARNING: No contact with the cloud",
        "Device: TEST-PC",
        f"Without contact since: {since}",
        "Until it returns, nobody notices if this agent stops.",
    ]
    lines = _text_of(back, world.now + timedelta(hours=2)).splitlines()
    assert lines[:3] == [
        "\u2705 The cloud answers again",
        "Device: TEST-PC",
        f"Without contact since: {since}",
    ]
    assert lines[3].startswith("Until: ")
    assert lines[4] == "Late message: it was made 2 h ago"


def test_a_database_error_does_not_stop_the_loop(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threading import Event

    from acessometro_agent.config import Config

    class SilentLog:
        def newest(self, channel: str) -> str | None:
            return None

        def read(self, source: object, after: object) -> Iterator[str]:
            return iter(())

    calls: list[bool | None] = []
    stop = Event()

    def broken(now: datetime, answered: bool | None) -> None:
        calls.append(answered)
        raise sqlite3.OperationalError("private detail")

    monkeypatch.setattr(world.watch, "check", broken)
    monkeypatch.setattr(stop, "wait", lambda seconds: stop.set() if len(calls) == 2 else None)
    runner.run(SilentLog(), world.store, Config(), stop, None, world.reporter, world.watch)
    assert calls == [True, None]
