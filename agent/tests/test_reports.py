import base64
import hashlib
import json
import logging
import re
import sqlite3
import sys
import threading
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from types import MappingProxyType
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from acessometro_agent import runner
from acessometro_agent.cloud import report, reporter
from acessometro_agent.cloud.client import Cloud
from acessometro_agent.cloud.report import is_reported, report_body
from acessometro_agent.cloud.reporter import Reporter
from acessometro_agent.cloud.signing import new_identity
from acessometro_agent.collectors.sources import SOURCES
from acessometro_agent.config import Config
from acessometro_agent.events import WindowsEvent, parse_event
from acessometro_agent.power import Power, State
from acessometro_agent.rules import AlertGroup, Level
from acessometro_agent.store import Store

FIXTURES = Path(__file__).parent / "fixtures"
SLEEP = (FIXTURES / "power-566-sleep.xml").read_text(encoding="utf-8")
SCHEMA = (Path(__file__).parents[2] / "cloud/ingest/report.ts").read_text(encoding="utf-8")
SECURITY = "Microsoft-Windows-Security-Auditing"
SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager"
NOW = datetime(2026, 1, 15, 12, tzinfo=UTC)
CYCLE = timedelta(seconds=10)
IDENTITY = new_identity("https://ingest.example.com")


def event(number: int, event_id: int = 7045, **fields: str) -> WindowsEvent:
    provider = "Service Control Manager" if event_id == 7045 else SECURITY
    return WindowsEvent(
        event_uid=f"{number:064x}",
        computer="PRIVATE-PC",
        channel="System",
        provider=provider,
        event_id=event_id,
        record_id=number,
        created_at=NOW + timedelta(milliseconds=number),
        fields=MappingProxyType(fields),
        values=(),
    )


def alert(number: int, count: int = 1) -> AlertGroup:
    key = f"R3:{number:064x}"
    return AlertGroup(
        key, "R3", Level.WARNING, "PRIVATE-PC", "private@example.com", NOW, NOW, count
    )


def change(session: int) -> str:
    """Event 566, with the power session that begins."""
    return SLEEP.replace('"NextSessionType">2<', f'"NextSessionType">{session}<')


class FakeCloud:
    """Behaves like the ingest Worker: checks the signature and stores all or nothing."""

    def __init__(self) -> None:
        self.reports: list[dict[str, Any]] = []
        self.times: list[str] = []
        self.requests = 0
        self.answer: Callable[[dict[str, Any]], httpx.Response | None] = lambda content: None
        self.clock_error: timedelta | None = None
        self.now = NOW

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        assert str(request.url) == "https://ingest.example.com/v1/report"
        time = request.headers["X-Time"]
        content = json.loads(request.content)
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(IDENTITY.public_key))
        digest = hashlib.sha256(request.content).hexdigest()
        lines = ["acessometro-report-v1", "POST", "/v1/report", IDENTITY.device, time]
        message = "\n".join([*lines, request.headers["X-Nonce"], digest])
        key.verify(base64.b64decode(request.headers["X-Signature"]), message.encode())
        if self.clock_error is not None:
            right = self.now + self.clock_error
            if abs(datetime.fromisoformat(time) - right) > timedelta(minutes=5):
                return httpx.Response(409, json={"server_time": right.isoformat()})
        answer = self.answer(content)
        if answer is not None:
            return answer
        self.reports.append(content)
        self.times.append(time)
        return httpx.Response(200, json={"accepted": {}})

    def uids(self, kind: str) -> list[str]:
        return [item["uid"] for content in self.reports for item in content[kind]]


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    with Store(tmp_path / "agent.db") as opened:
        yield opened


@pytest.fixture
def cloud() -> FakeCloud:
    return FakeCloud()


@pytest.fixture
def power() -> Power:
    return Power(lambda: NOW)


@pytest.fixture
def agent(store: Store, cloud: FakeCloud, power: Power) -> Reporter:
    client = Cloud(IDENTITY.address, httpx.MockTransport(cloud))
    made = Reporter(store, client, IDENTITY, "0.1.0", power, lambda: cloud.now)
    power.announce = made.announce
    made.start(NOW)
    return made


def cycles(agent: Reporter, cloud: FakeCloud, count: int, start: datetime = NOW) -> datetime:
    now = start
    for _ in range(count):
        cloud.now = now
        agent.report_due(now)
        now += CYCLE
    return now


# What a report says


def listed(name: str) -> set[str]:
    """The values of one list in the schema of the cloud."""
    match = re.search(
        rf"{name}: z\s*(?:\.array\()?\s*\(?(?:z)?\.enum\(\[(.*?)\]\)", SCHEMA, re.DOTALL
    )
    assert match, name
    return set(re.findall(r'"([^"]+)"', match.group(1)))


def test_the_lists_are_the_same_as_in_the_cloud() -> None:
    assert set(report.EVENT_TYPES.values()) == listed("type")
    assert set(report.LOGS.values()) == listed("unreadable_logs")
    assert {"local", "rdp", "chrome_remote_desktop"} == listed("route")
    assert {state.value for state in State} == listed("state")
    assert {level.value for level in Level} == listed("level")
    assert f"MAX_ITEMS = {report.MAX_ITEMS};" in SCHEMA


def test_every_event_that_is_read_has_a_name_in_the_cloud() -> None:
    read = {(p, i) for source in SOURCES for p, ids in source.events.items() for i in ids}
    assert set(report.EVENT_TYPES) == read
    assert set(report.LOGS) == {source.channel for source in SOURCES}


def test_nothing_from_the_events_gets_out_except_type_time_and_route() -> None:
    events = [parse_event(p.read_text(encoding="utf-8")) for p in FIXTURES.glob("*.xml")]
    wanted = [e for e in events if is_reported(e)]
    assert len(wanted) >= 10
    an_alert = replace(alert(1), key=f"R3:{'ab' * 32}")
    content = json.loads(report_body(State.AWAKE, "0.1.0", 0, [], [an_alert], wanted))

    for item in content["events"]:
        assert set(item) <= {"uid", "type", "at", "route"}
        assert re.fullmatch("[0-9a-f]{64}", item["uid"])
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", item["at"])
    text = json.dumps(content).lower()
    private = {"private", "example.com", "s-1-5-"}
    for e in events:
        values = [e.computer, *e.values, *e.fields.values()]
        # Short values such as "2" also appear in times and identifiers.
        private |= {value.strip().lower() for value in values if len(value.strip()) > 6}
    assert not [value for value in private if value in text]


@pytest.mark.parametrize(
    ("event_id", "fields", "route"),
    [
        (4624, {"LogonType": "2"}, "local"),
        (4624, {"LogonType": "11"}, "local"),
        (4624, {"LogonType": "10"}, "rdp"),
        (4625, {"LogonType": "3"}, None),
        (4720, {"LogonType": "2"}, None),
    ],
)
def test_the_route_of_a_login(event_id: int, fields: dict[str, str], route: str | None) -> None:
    (item,) = json.loads(
        report_body(State.AWAKE, "0.1.0", 0, [], [], [event(1, event_id, **fields)])
    )["events"]
    assert item.get("route") == route


@pytest.mark.parametrize(("address", "route"), [("LOCAL", "local"), ("192.0.2.1", "rdp")])
def test_the_route_of_a_session(address: str, route: str) -> None:
    session = replace(event(1, 21, Address=address), provider=SESSIONS)
    body = report_body(State.AWAKE, "0.1.0", 0, [], [], [session])
    assert json.loads(body)["events"][0]["route"] == route
    assert b"192.0.2.1" not in body


def test_the_check_of_the_browser_is_not_reported() -> None:
    def fixture(name: str) -> WindowsEvent:
        return parse_event((FIXTURES / name).read_text(encoding="utf-8"))

    assert not is_reported(fixture("security-4625-browser-check.xml"))
    assert is_reported(fixture("security-4625-wrong-password.xml"))
    assert not is_reported(fixture("hello-7001-wrong-pin.xml"))


def test_the_largest_report_fits_in_the_limit_of_the_cloud() -> None:
    body = report_body(
        State.AWAKE,
        "0.1.0",
        10**9,
        [source.channel for source in SOURCES],
        [alert(i, 10**9) for i in range(report.MAX_ITEMS)],
        [replace(event(i, 3), provider="chromoting") for i in range(report.MAX_ITEMS)],
    )
    assert len(body) < 32 * 1024
    assert json.loads(body)["queue_size"] == 1_000_000


# When


def test_reports_every_5_minutes_without_news(agent: Reporter, cloud: FakeCloud) -> None:
    cycles(agent, cloud, 61)
    assert len(cloud.reports) == 3
    assert cloud.reports[0] == {
        "state": "awake",
        "agent_version": "0.1.0",
        "queue_size": 0,
        "unreadable_logs": [],
        "alerts": [],
        "events": [],
    }


def test_an_alert_goes_in_the_next_cycle_and_again_when_it_grows(
    agent: Reporter, store: Store, cloud: FakeCloud
) -> None:
    now = cycles(agent, cloud, 2)
    store.save_group(alert(1))
    now = cycles(agent, cloud, 3, now)
    store.save_group(alert(1, count=4))
    cycles(agent, cloud, 3, now)
    assert [a["count"] for r in cloud.reports for a in r["alerts"]] == [1, 4]
    assert len(cloud.reports) == 3


def test_events_wait_for_the_regular_report(
    agent: Reporter, store: Store, cloud: FakeCloud
) -> None:
    now = cycles(agent, cloud, 1)
    store.add_events([event(1)])
    now = cycles(agent, cloud, 28, now)
    assert cloud.uids("events") == []
    cycles(agent, cloud, 3, now)
    assert cloud.uids("events") == [event(1).event_uid]


def test_many_events_go_in_several_reports(agent: Reporter, store: Store, cloud: FakeCloud) -> None:
    store.add_events([event(i) for i in range(120)])
    cycles(agent, cloud, 5)
    assert [len(r["events"]) for r in cloud.reports] == [50, 50, 20]
    assert len(set(cloud.uids("events"))) == 120


def test_events_that_are_not_reported_do_not_block_the_others(
    agent: Reporter, store: Store, cloud: FakeCloud
) -> None:
    store.add_events([replace(event(i), provider="other") for i in range(60)] + [event(99)])
    cycles(agent, cloud, 3)
    assert cloud.uids("events") == [event(99).event_uid]


def test_the_history_stays_on_the_pc(store: Store, cloud: FakeCloud) -> None:
    store.add_events([event(1)])
    store.save_group(alert(1))
    client = Cloud(IDENTITY.address, httpx.MockTransport(cloud))
    Reporter(store, client, IDENTITY, "0.1.0", Power(), lambda: cloud.now).start(NOW)
    store.add_events([event(2)])
    # A restart must not skip what is waiting.
    again = Reporter(store, client, IDENTITY, "0.1.0", Power(), lambda: cloud.now)
    again.start(NOW)
    cycles(again, cloud, 1)
    assert cloud.uids("events") == [event(2).event_uid]
    assert cloud.uids("alerts") == []


def test_says_which_logs_cannot_be_read(agent: Reporter, store: Store, cloud: FakeCloud) -> None:
    store.set_channel_status("Security", NOW, "access denied")
    store.set_channel_status("System", NOW, None)
    store.enqueue("k", "{}", NOW)
    cycles(agent, cloud, 1)
    assert cloud.reports[0]["unreadable_logs"] == ["security"]
    assert cloud.reports[0]["queue_size"] == 1


# Failures


def offline(content: dict[str, Any]) -> httpx.Response:
    raise httpx.ConnectError("private detail")


@pytest.mark.parametrize("failure", [offline, lambda content: httpx.Response(500)])
def test_nothing_is_lost_or_repeated_while_the_cloud_fails(
    agent: Reporter,
    store: Store,
    cloud: FakeCloud,
    caplog: pytest.LogCaptureFixture,
    failure: Callable[[dict[str, Any]], httpx.Response],
) -> None:
    caplog.set_level(logging.INFO)
    cloud.answer = failure
    store.add_events([event(1)])
    store.save_group(alert(1))
    now = cycles(agent, cloud, 360)  # one hour
    # Waits of 10, 20, 40, 80 and 160 s, and then 5 minutes.
    assert 14 <= cloud.requests <= 18
    cloud.answer = lambda content: None
    cycles(agent, cloud, 40, now)
    assert cloud.uids("events") == [event(1).event_uid]
    assert cloud.uids("alerts") == [alert(1).key]
    assert [r.levelname for r in caplog.records if "Cloud" in r.message] == ["ERROR", "INFO"]
    assert "private detail" not in caplog.text


def test_when_refused_it_waits_15_minutes(
    agent: Reporter, store: Store, cloud: FakeCloud, caplog: pytest.LogCaptureFixture
) -> None:
    cloud.answer = lambda content: httpx.Response(401)
    store.save_group(alert(1))
    now = cycles(agent, cloud, 91)
    assert cloud.requests == 2
    assert "refused (401)" in caplog.text
    cloud.answer = lambda content: None
    cycles(agent, cloud, 91, now)
    assert cloud.uids("alerts") == [alert(1).key]


def test_puts_aside_only_what_the_cloud_does_not_accept(
    agent: Reporter, store: Store, cloud: FakeCloud, caplog: pytest.LogCaptureFixture
) -> None:
    bad = {event(7).event_uid, event(31).event_uid, alert(3).key}

    def answer(content: dict[str, Any]) -> httpx.Response | None:
        items = {item["uid"] for item in content["events"] + content["alerts"]}
        return httpx.Response(400) if items & bad else None

    cloud.answer = answer
    store.add_events([event(i) for i in range(50)])
    for i in range(5):
        store.save_group(alert(i))
    before = 0
    now = NOW
    for _ in range(6):
        now = cycles(agent, cloud, 1, now)
        assert cloud.requests - before <= 20
        before = cloud.requests
    sent = cloud.uids("events") + cloud.uids("alerts")
    assert len(sent) == len(set(sent)) == 52
    assert not bad & set(sent)
    assert caplog.text.count("did not accept") == 3
    assert "PRIVATE" not in caplog.text
    requests = cloud.requests
    cycles(agent, cloud, 5, now)
    assert cloud.requests == requests


def test_keeps_everything_if_even_an_empty_report_is_not_accepted(
    agent: Reporter, store: Store, cloud: FakeCloud
) -> None:
    cloud.answer = lambda content: httpx.Response(400)
    store.add_events([event(i) for i in range(10)])
    now = cycles(agent, cloud, 91)
    assert cloud.requests == 4
    cloud.answer = lambda content: None
    cycles(agent, cloud, 91, now)
    assert len(cloud.uids("events")) == 10


@pytest.mark.parametrize("error", [timedelta(hours=3), timedelta(days=-400)])
def test_signs_with_the_time_of_the_cloud_if_the_clock_is_wrong(
    agent: Reporter, cloud: FakeCloud, caplog: pytest.LogCaptureFixture, error: timedelta
) -> None:
    cloud.clock_error = error
    now = cycles(agent, cloud, 61)
    assert (len(cloud.reports), cloud.requests) == (3, 4)
    assert caplog.text.count("clock of this PC is wrong") == 1
    # The clock is corrected later.
    cloud.clock_error = timedelta(0)
    cycles(agent, cloud, 31, now)
    assert len(cloud.reports) == 4


@pytest.mark.parametrize(
    "body", [b"", b"[]", b'{"server_time": 5}', b'{"server_time": "2026-01-15"}']
)
def test_a_strange_answer_is_only_a_failure(agent: Reporter, cloud: FakeCloud, body: bytes) -> None:
    cloud.answer = lambda content: httpx.Response(409, content=body)
    cycles(agent, cloud, 3)
    assert cloud.reports == []


def test_a_clock_set_back_does_not_stop_the_reports(agent: Reporter, cloud: FakeCloud) -> None:
    cycles(agent, cloud, 1)
    cycles(agent, cloud, 1, NOW - timedelta(days=30))
    cloud.answer = offline
    cycles(agent, cloud, 31, NOW - timedelta(days=30))
    cloud.answer = lambda content: None
    cycles(agent, cloud, 1, NOW - timedelta(days=60))
    assert len(cloud.reports) == 3


# Shutdown


def test_announces_the_shutdown_once_even_while_waiting(
    agent: Reporter, store: Store, cloud: FakeCloud, power: Power, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    cloud.answer = offline
    cycles(agent, cloud, 1)
    power.shutting_down()
    assert "shutdown could not be announced" in caplog.text
    cloud.answer = lambda content: None
    store.add_events([event(1)])
    agent.announce()
    agent.announce()
    power.shutting_down()
    assert [(r["state"], r["events"]) for r in cloud.reports] == [("shutdown", [])]
    assert caplog.text.count("shutdown announced") == 1


# Screen off, sleep and Fast Startup


def reported(cloud: FakeCloud) -> list[str]:
    return [content["state"] for content in cloud.reports]


def test_the_screen_goes_in_the_next_cycle(agent: Reporter, cloud: FakeCloud, power: Power) -> None:
    now = cycles(agent, cloud, 2)
    power.changed(change(1))
    now = cycles(agent, cloud, 32, now)
    power.changed(change(0))
    cycles(agent, cloud, 2, now)
    assert reported(cloud) == ["awake", "screen_off", "screen_off", "awake"]


def test_sleep_is_announced_without_waiting_for_the_cycle(
    agent: Reporter, store: Store, cloud: FakeCloud, power: Power
) -> None:
    now = cycles(agent, cloud, 1)
    store.add_events([event(1)])
    # Windows tells from another thread, where the store cannot be used.
    thread = threading.Thread(target=power.changed, args=[change(2)])
    thread.start()
    thread.join(5)
    assert reported(cloud) == ["awake", "sleeping"]
    # A short wake-up without the screen, and without network.
    cloud.answer = offline
    power.changed(change(1))
    power.changed(change(2))
    cycles(agent, cloud, 3, now)
    assert cloud.requests == 2
    # The regular report still says so.
    cloud.answer = lambda content: None
    cycles(agent, cloud, 1, NOW + reporter.EVERY)
    assert reported(cloud) == ["awake", "sleeping", "sleeping"]


def test_a_sleep_that_could_not_be_announced_goes_in_the_next_cycle(
    agent: Reporter, cloud: FakeCloud, power: Power, caplog: pytest.LogCaptureFixture
) -> None:
    now = cycles(agent, cloud, 1)
    cloud.answer = offline
    power.changed(change(2))
    assert "sleeping could not be announced" in caplog.text
    cloud.answer = lambda content: None
    cycles(agent, cloud, 1, now)
    assert reported(cloud) == ["awake", "sleeping"]


def test_announces_a_shutdown_with_fast_startup(
    agent: Reporter, cloud: FakeCloud, power: Power
) -> None:
    now = cycles(agent, cloud, 1)
    power.suspended()
    power.changed(change(3))
    assert reported(cloud) == ["awake", "shutdown"]
    power.changed(change(1))
    power.changed(change(0))
    cycles(agent, cloud, 1, now)
    assert reported(cloud) == ["awake", "shutdown", "awake"]


def test_waking_up_does_not_wait_because_of_failures_while_sleeping(
    agent: Reporter, cloud: FakeCloud, power: Power
) -> None:
    now = cycles(agent, cloud, 1)
    power.changed(change(2))
    cloud.answer = offline
    now = cycles(agent, cloud, 200, now)
    cloud.answer = lambda content: None
    power.changed(change(0))
    cycles(agent, cloud, 1, now)
    assert reported(cloud) == ["awake", "sleeping", "awake"]


def test_the_newest_state_has_the_newest_time_while_another_report_is_on_its_way(
    agent: Reporter, cloud: FakeCloud, power: Power
) -> None:
    """The screen goes off and the PC sleeps 0.1 s later, as with Start > Sleep."""
    now = cycles(agent, cloud, 1)
    power.changed(change(1))

    def slow(content: dict[str, Any]) -> None:
        if content["state"] == "screen_off":
            cloud.now += timedelta(milliseconds=100)
            thread = threading.Thread(target=power.changed, args=[change(2)])
            thread.start()
            thread.join(5)
            assert not thread.is_alive()

    cloud.answer = slow
    now = cycles(agent, cloud, 1, now)
    # The older one arrived last, and the cloud ignores it because of its time.
    assert reported(cloud) == ["awake", "sleeping", "screen_off"]
    assert cloud.times[1] > cloud.times[2]
    requests = cloud.requests
    cycles(agent, cloud, 3, now)
    assert cloud.requests == requests


def test_sleeping_again_while_the_wake_up_is_still_on_its_way(
    agent: Reporter, cloud: FakeCloud, power: Power
) -> None:
    now = cycles(agent, cloud, 1)
    power.changed(change(2))
    power.changed(change(0))

    def slow(content: dict[str, Any]) -> None:
        if content["state"] == "awake":
            power.changed(change(2))

    cloud.answer = slow
    cycles(agent, cloud, 1, now)
    assert reported(cloud) == ["awake", "sleeping", "sleeping", "awake"]


class SilentLog:
    def newest(self, channel: str) -> str | None:
        return None

    def read(self, source: object, after: object) -> Iterator[str]:
        return iter(())


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
@pytest.mark.parametrize(
    ("by_windows", "first_answer"),
    [(True, lambda content: None), (True, offline), (False, offline)],
)
def test_only_a_shutdown_of_windows_is_announced(
    tmp_path: Path,
    cloud: FakeCloud,
    monkeypatch: pytest.MonkeyPatch,
    by_windows: bool,
    first_answer: Callable[[dict[str, Any]], httpx.Response | None],
) -> None:
    from acessometro_agent.cloud import identity

    stop, power = Event(), Power()
    client = Cloud(IDENTITY.address, httpx.MockTransport(cloud))
    monkeypatch.setattr(identity, "load_identity", lambda path: IDENTITY)
    monkeypatch.setattr(runner, "Cloud", lambda address: client)
    monkeypatch.setattr("acessometro_agent.collectors.windows_log.WindowsLog", SilentLog)

    def wait(seconds: float) -> None:
        if by_windows:
            cloud.answer = first_answer
            power.shutting_down()
            cloud.answer = lambda content: None
        stop.set()

    monkeypatch.setattr(stop, "wait", wait)
    runner.serve(tmp_path, stop, power)
    # Once, also when the first attempt failed.
    assert [r["state"] for r in cloud.reports] == ["awake", *(["shutdown"] if by_windows else [])]


# The loop


def test_the_cloud_cannot_stop_the_loop(
    store: Store, agent: Reporter, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[datetime] = []
    stop = Event()

    def broken(now: datetime) -> None:
        calls.append(now)
        raise sqlite3.OperationalError("private detail")

    monkeypatch.setattr(agent, "report_due", broken)
    monkeypatch.setattr(stop, "wait", lambda seconds: stop.set() if len(calls) == 3 else None)
    runner.run(SilentLog(), store, Config(), stop, None, agent)
    assert len(calls) == 3


def test_the_waits_are_shorter_than_the_silence_alert() -> None:
    assert timedelta(minutes=10) >= reporter.EVERY + reporter._MAX_WAIT
