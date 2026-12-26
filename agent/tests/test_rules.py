"""Every rule has three cases: it fires, it does not fire, it does not repeat.

R8, R9, the Defender half of R7, firewall event 2003 and remote RDP sessions were never
seen on a real PC here. Their events are built from the templates that Windows ships
("documented" below), so these tests do not prove that Windows writes them that way.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from acessometro_agent.config import Config
from acessometro_agent.events import WindowsEvent, parse_event
from acessometro_agent.rules import AlertGroup, Detection, Level, evaluate, group

FIXTURES = Path(__file__).parent / "fixtures"
CONFIG = Config()
START = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
DEFENDER = "Microsoft-Windows-Windows Defender"
FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security"
SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager"


def fixture(name: str) -> WindowsEvent:
    return parse_event((FIXTURES / f"{name}.xml").read_text(encoding="utf-8"))


WRONG_PIN = fixture("security-4625-wrong-pin")
BROWSER = fixture("security-4625-browser-check")
SIGN_IN = fixture("security-4624-sign-in-token-1")
SIGN_IN_2 = fixture("security-4624-sign-in-token-2")
CONNECTED = fixture("chromoting-1-connected")
DENIED = fixture("chromoting-3-denied")
SESSION = fixture("session-21-local")
CREATED = fixture("security-4720-account-created")
ADMIN = fixture("security-4732-added-to-administrators")
FIREWALL_OFF = fixture("firewall-2082-profile-off")
SERVICE = fixture("system-7045-service-installed")


def at(event: WindowsEvent, seconds: float, **fields: str) -> WindowsEvent:
    """The same event at another time, as a new record."""
    time = START + timedelta(seconds=seconds)
    return replace(
        event,
        event_uid=f"{event.event_uid}-{seconds}",
        created_at=time,
        fields={**event.fields, **fields},
    )


def documented(channel: str, provider: str, event_id: int, **fields: str) -> WindowsEvent:
    return replace(
        SERVICE,
        event_uid=f"{provider}-{event_id}",
        channel=channel,
        provider=provider,
        event_id=event_id,
        created_at=START,
        fields=fields,
    )


LOG_CLEARED = documented("Security", "Microsoft-Windows-Eventlog", 1102, SubjectUserName="testuser")
THREAT = documented(f"{DEFENDER}/Operational", DEFENDER, 1116, **{"Threat ID": "2147519003"})
DEFENDER_OFF = documented(f"{DEFENDER}/Operational", DEFENDER, 5001)
FIREWALL_OFF_OLD = documented(
    f"{FIREWALL}/Firewall", FIREWALL, 2003, SettingType="1", SettingValue="00000000"
)
RDP = documented(
    f"{SESSIONS}/Operational", SESSIONS, 21, User="TEST-PC\\testuser", Address="203.0.113.10"
)


def run(*events: WindowsEvent) -> list[Detection]:
    return evaluate(events, [], CONFIG)


def fired(*events: WindowsEvent) -> list[str]:
    return [d.rule for d in run(*events)]


def alerts(*events: WindowsEvent) -> list[tuple[str, int]]:
    """Rule and count of each alert after grouping."""
    return [(g.rule, g.count) for g in group(run(*events), [], CONFIG)]


def failures(count: int, start: float = 0, step: float = 10) -> list[WindowsEvent]:
    return [at(WRONG_PIN, start + i * step) for i in range(count)]


# R1 Repeated attempts


def test_r1_fires_at_the_fifth_failure() -> None:
    detections = run(*failures(5))

    assert [(d.rule, d.level) for d in detections] == [("R1", Level.CRITICAL)]
    assert detections[0].occurred_at == START + timedelta(seconds=40)


def test_r1_does_not_fire_below_the_threshold_or_when_spread_out() -> None:
    assert fired(*failures(4)) == []
    assert fired(*failures(8, step=151)) == []


def test_r1_window_includes_its_limit() -> None:
    assert fired(*failures(5, step=150)) == ["R1"]


def test_r1_does_not_repeat() -> None:
    assert alerts(*failures(9)) == [("R1", 5)]


def test_r1_ignores_the_browser_check() -> None:
    assert fired(*[at(BROWSER, i) for i in range(20)]) == []


def test_r1_counts_that_code_when_it_does_not_come_from_a_signed_in_user() -> None:
    # Only the browser pattern is ignored, so an attacker cannot hide behind the code.
    network = [at(BROWSER, i, LogonType="3") for i in range(5)]
    lock_screen = [at(BROWSER, i, SubjectUserSid="S-1-5-18") for i in range(5)]

    assert fired(*network) == ["R1"]
    assert fired(*lock_screen) == ["R1"]


# Seen on 2026-12-26: with a password on the account, the same check gives another code.
BROWSER_WITH_PASSWORD = {"Status": "0xc000006d", "SubStatus": "0xc000006a"}
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


@pytest.mark.parametrize(
    "program",
    [
        EDGE,
        EDGE.upper(),
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ],
)
def test_r1_ignores_the_browser_check_on_an_account_with_password(program: str) -> None:
    check = {**BROWSER_WITH_PASSWORD, "ProcessName": program}

    assert fired(*[at(BROWSER, i, **check) for i in range(20)]) == []


@pytest.mark.parametrize(
    "change",
    [
        {"ProcessName": r"C:\Users\testuser\Downloads\msedge.exe"},
        {"ProcessName": r"C:\Users\testuser\Program Files\Google\Chrome\Application\chrome.exe"},
        {"ProcessName": r"D:\Program Files\Google\Chrome\Application\chrome.exe"},
        {"ProcessName": r"C:\Program Files\Google\Chrome\Application\..\other\chrome.exe"},
        {"ProcessName": EDGE + ".exe"},
        {"ProcessName": EDGE + "\n"},
        {"ProcessName": r"C:\Windows\System32\svchost.exe"},
        {"ProcessName": ""},
        {"TargetUserName": "administrator"},
        {"TargetUserName": "", "SubjectUserName": ""},
        {"SubjectUserSid": "S-1-5-18"},
        {"LogonType": "3"},
        {"LogonProcessName": "User32 "},
        {"SubStatus": "0xc0000064"},
    ],
)
def test_r1_counts_a_wrong_password_that_is_not_exactly_that_check(change: dict[str, str]) -> None:
    attempt = {**BROWSER_WITH_PASSWORD, "ProcessName": EDGE, **change}

    assert fired(*[at(BROWSER, i, **attempt) for i in range(5)]) == ["R1"]


def test_r1_counts_attempts_on_different_accounts_together() -> None:
    assert fired(*[at(WRONG_PIN, i, TargetUserName=f"user{i}") for i in range(5)]) == ["R1"]


# R2 Success after failures


def test_r2_fires_on_a_sign_in_after_r1() -> None:
    detections = run(*failures(5), at(SIGN_IN, 60))

    assert [(d.rule, d.level) for d in detections] == [
        ("R1", Level.CRITICAL),
        ("R2", Level.CRITICAL),
    ]


def test_r2_does_not_fire_without_r1_or_too_late() -> None:
    assert fired(at(SIGN_IN, 0)) == []
    assert fired(*failures(4), at(SIGN_IN, 60)) == []
    assert fired(at(SIGN_IN, 0), *failures(5, start=1)) == ["R1"]
    assert fired(*failures(5), at(SIGN_IN, 40 + 601)) == ["R1"]


def test_r2_does_not_repeat() -> None:
    # Windows writes one event per token for the same sign-in.
    assert SIGN_IN.fields["TargetLinkedLogonId"] == SIGN_IN_2.fields["TargetLogonId"]
    both = [at(SIGN_IN, 60), at(SIGN_IN_2, 60.001)]

    assert alerts(*failures(5), *both) == [("R1", 1), ("R2", 1)]


@pytest.mark.parametrize(
    "fields",
    [
        {"LogonType": "5"},
        {"LogonType": "4"},
        {"TargetUserSid": "S-1-5-18"},
        {"TargetUserSid": "S-1-5-90-0-1"},
        {"TargetUserSid": "S-1-5-7"},
    ],
    ids=["service", "scheduled-task", "system", "window-manager", "anonymous"],
)
def test_r2_ignores_windows_itself(fields: dict[str, str]) -> None:
    assert fired(*failures(5), at(SIGN_IN, 60, **fields)) == ["R1"]


# R3 Remote connection


def test_r3_fires_for_chrome_remote_desktop() -> None:
    assert [(d.rule, d.level) for d in run(CONNECTED)] == [("R3", Level.WARNING)]


def test_r3_fires_for_rdp_logon_and_reconnection() -> None:
    assert fired(RDP) == ["R3"]
    assert fired(replace(RDP, event_id=25)) == ["R3"]


def test_r3_does_not_fire_for_local_sessions_or_other_programs() -> None:
    assert fired(SESSION) == []
    assert fired(replace(CONNECTED, provider="other")) == []
    assert fired(fixture("chromoting-2-disconnected"), fixture("chromoting-4-route")) == []


def test_r3_does_not_repeat_for_the_same_account_within_30_minutes() -> None:
    # Each connection has its own session after the "/".
    again = replace(at(CONNECTED, 1799), values=("User@Example.com/chromoting_ftl_other",))

    assert alerts(at(CONNECTED, 0), again) == [("R3", 2)]
    assert alerts(at(CONNECTED, 0), at(CONNECTED, 1800)) == [("R3", 1), ("R3", 1)]


def test_r3_always_alerts_for_another_account() -> None:
    other = replace(at(CONNECTED, 1), values=("other@example.com/chromoting_ftl_1",))

    assert alerts(at(CONNECTED, 0), other) == [("R3", 1), ("R3", 1)]


@pytest.mark.parametrize("values", [(), ("a", "b")], ids=["none", "two"])
def test_r3_still_fires_if_the_fields_change(values: tuple[str, ...]) -> None:
    assert fired(replace(CONNECTED, values=values)) == ["R3"]


# R4 Remote access denied


def test_r4_fires() -> None:
    assert [(d.rule, d.level) for d in run(DENIED)] == [("R4", Level.WARNING)]


def test_r4_does_not_fire_for_other_programs() -> None:
    assert fired(replace(DENIED, provider="other")) == []


def test_r4_does_not_repeat_even_with_other_accounts() -> None:
    # Whoever is denied chooses the account, and must not be able to flood the phone.
    many = [replace(at(DENIED, i), values=(f"user{i}@example.com/x",)) for i in range(50)]

    assert alerts(*many) == [("R4", 50)]


# R5 New account


def test_r5_fires() -> None:
    assert [(d.rule, d.level) for d in run(CREATED)] == [("R5", Level.CRITICAL)]


def test_r5_does_not_fire_when_an_account_is_deleted() -> None:
    assert fired(fixture("security-4726-account-deleted")) == []


def test_r5_does_not_repeat_but_separates_accounts() -> None:
    other = at(CREATED, 2, TargetSid="S-1-5-21-1000000001-1000000002-1000000003-1003")

    assert alerts(at(CREATED, 0), at(CREATED, 1), other) == [("R5", 2), ("R5", 1)]


# R6 New administrator


def test_r6_fires() -> None:
    assert [(d.rule, d.level) for d in run(ADMIN)] == [("R6", Level.CRITICAL)]


def test_r6_does_not_fire_for_other_groups_whatever_their_name() -> None:
    assert fired(at(ADMIN, 0, TargetSid="S-1-5-32-545")) == []


def test_r6_does_not_depend_on_the_windows_language() -> None:
    assert fired(at(ADMIN, 0, TargetUserName="Administradores")) == ["R6"]


def test_r6_does_not_repeat() -> None:
    assert alerts(at(ADMIN, 0), at(ADMIN, 1)) == [("R6", 2)]


# R7 Protection off


@pytest.mark.parametrize("event", [FIREWALL_OFF, FIREWALL_OFF_OLD, DEFENDER_OFF])
def test_r7_fires(event: WindowsEvent) -> None:
    assert [(d.rule, d.level) for d in run(event)] == [("R7", Level.CRITICAL)]


def test_r7_does_not_fire_when_turned_on_or_for_other_settings() -> None:
    assert fired(fixture("firewall-2082-profile-on")) == []
    assert fired(at(FIREWALL_OFF, 0, SettingType="2")) == []


def test_r7_does_not_repeat_but_separates_firewall_and_antivirus() -> None:
    profiles = [at(FIREWALL_OFF, i, Profiles=p) for i, p in enumerate("124")]

    assert alerts(*profiles, at(DEFENDER_OFF, 5)) == [("R7", 3), ("R7", 1)]


# R8 Tracks erased


def test_r8_fires() -> None:
    assert [(d.rule, d.level) for d in run(LOG_CLEARED)] == [("R8", Level.CRITICAL)]


def test_r8_does_not_fire_for_other_providers() -> None:
    assert fired(replace(LOG_CLEARED, provider="other")) == []


def test_r8_does_not_repeat() -> None:
    assert alerts(at(LOG_CLEARED, 0), at(LOG_CLEARED, 1)) == [("R8", 2)]


# R9 Threat detected


def test_r9_fires() -> None:
    assert [(d.rule, d.level) for d in run(THREAT)] == [("R9", Level.CRITICAL)]


def test_r9_does_not_fire_for_other_defender_events() -> None:
    assert fired(replace(THREAT, event_id=1000)) == []


def test_r9_does_not_repeat_but_separates_threats() -> None:
    other = at(THREAT, 2, **{"Threat ID": "1"})

    assert alerts(at(THREAT, 0), at(THREAT, 1), other) == [("R9", 2), ("R9", 1)]


# R10 New service


def test_r10_fires() -> None:
    assert [(d.rule, d.level) for d in run(SERVICE)] == [("R10", Level.INFO)]


def test_r10_does_not_fire_for_other_system_events() -> None:
    assert fired(replace(SERVICE, event_id=7036)) == []
    assert fired(replace(SERVICE, provider="other")) == []


def test_r10_does_not_repeat_but_separates_services() -> None:
    other = at(SERVICE, 2, ServiceName="Other")

    assert alerts(at(SERVICE, 0), at(SERVICE, 1), other) == [("R10", 2), ("R10", 1)]


# Batches


def test_history_completes_a_burst_without_firing_again() -> None:
    events = failures(6)

    assert [d.rule for d in evaluate(events[4:5], events[:4], CONFIG)] == ["R1"]
    # Old events never fire again, even if they are passed as new and as history.
    assert evaluate([], events, CONFIG) == []
    assert len(evaluate(events[5:], events, CONFIG)) == 1


def test_history_length_covers_r1_and_then_r2() -> None:
    assert CONFIG.history == timedelta(minutes=20)
    events = [*failures(5, step=150), at(SIGN_IN, 1200)]

    assert fired(*events) == ["R1", "R2"]


def test_order_of_arrival_does_not_matter() -> None:
    events = [*failures(5), at(SIGN_IN, 60)]

    assert run(*reversed(events)) == run(*events)


def test_missing_fields_never_stop_the_other_rules() -> None:
    names = [p.stem for p in FIXTURES.glob("*.xml")]
    empty = [replace(fixture(n), fields={}, values=()) for n in names]

    assert "R5" in fired(*empty, LOG_CLEARED)
    assert "R8" in fired(*empty, LOG_CLEARED)


# Grouping


def test_group_continues_after_a_restart() -> None:
    first = group(run(at(CONNECTED, 0)), [], CONFIG)
    second = group(run(at(CONNECTED, 60)), first, CONFIG)

    assert [(g.key, g.count) for g in second] == [(first[0].key, 2)]
    assert second[0].first_at == START
    assert second[0].last_at == START + timedelta(seconds=60)


def test_group_returns_only_what_changed() -> None:
    open_groups = group(run(at(CONNECTED, 0), at(DENIED, 0)), [], CONFIG)

    assert [g.rule for g in group(run(at(DENIED, 1)), open_groups, CONFIG)] == ["R4"]
    assert group([], open_groups, CONFIG) == []


def test_group_keys_are_unique_and_hold_no_personal_data() -> None:
    groups: list[AlertGroup] = group(run(CONNECTED, DENIED, CREATED, RDP), [], CONFIG)

    assert len({g.key for g in groups}) == 4
    assert not any("example.com" in g.key or "testuser" in g.key for g in groups)


def test_other_computers_are_grouped_apart() -> None:
    other = replace(at(CONNECTED, 1), computer="OTHER-PC")

    assert alerts(at(CONNECTED, 0), other) == [("R3", 1), ("R3", 1)]
