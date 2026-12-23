from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from acessometro_agent.events import MAX_XML_CHARS, EventParseError, WindowsEvent, parse_event

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE_PATHS = sorted(FIXTURES.glob("*.xml"))


def read(name: str) -> str:
    return (FIXTURES / f"{name}.xml").read_text(encoding="utf-8")


def parse(name: str) -> WindowsEvent:
    return parse_event(read(name))


def synthetic(
    *,
    event_id: str = "1",
    record_id: str = "7",
    time: str = "2026-01-15T10:00:00.1234567Z",
    channel: str = "Application",
    computer: str = "TEST-PC",
    data: str = "<EventData><Data>x</Data></EventData>",
) -> str:
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="test" /><EventID>{event_id}</EventID>'
        f'<TimeCreated SystemTime="{time}" /><EventRecordID>{record_id}</EventRecordID>'
        f"<Channel>{channel}</Channel><Computer>{computer}</Computer></System>{data}</Event>"
    )


@pytest.mark.parametrize("path", FIXTURE_PATHS, ids=lambda p: p.stem)
def test_every_fixture_parses(path: Path) -> None:
    event = parse_event(path.read_text(encoding="utf-8"))

    # The ID in the file name is written by hand, so it checks the parser.
    assert str(event.event_id) in path.stem.split("-")
    assert event.computer == "TEST-PC"
    assert event.created_at.utcoffset() == timedelta(0)
    assert event.fields or event.values


def test_all_fixtures_are_found() -> None:
    assert len(FIXTURE_PATHS) == 19


def test_reads_system_and_named_fields() -> None:
    event = parse("security-4625-wrong-pin")

    assert event.channel == "Security"
    assert event.provider == "Microsoft-Windows-Security-Auditing"
    assert event.event_id == 4625
    assert event.record_id == 1005
    assert event.created_at == datetime(2026, 1, 15, 10, 2, 33, 850430, tzinfo=UTC)
    assert event.fields["TargetUserName"] == "testuser"
    assert event.fields["SubStatus"] == "0xc000006a"
    assert event.values == ()


def test_field_values_are_kept_exactly() -> None:
    assert parse("security-4625-wrong-pin").fields["LogonProcessName"] == "User32 "


def test_unnamed_fields_keep_their_position_even_when_empty() -> None:
    event = parse("chromoting-4-route")

    assert event.fields == {}
    assert event.values[1:] == ("203.0.113.10:50000", "198.51.100.20:50001", "", "relay")


def test_reads_user_data() -> None:
    event = parse("session-21-local")

    assert event.fields == {"User": "TEST-PC\\testuser", "SessionID": "1", "Address": "LOCAL"}


def test_repeated_field_keeps_the_first_value() -> None:
    # Seen in real events from the TPM and Intel audio providers.
    data = '<EventData><Data Name="A">1</Data><Data Name="A">2</Data></EventData>'

    assert parse_event(synthetic(data=data)).fields == {"A": "1"}


def test_event_without_data() -> None:
    event = parse_event(synthetic(data=""))

    assert event.fields == {}
    assert event.values == ()


def test_fields_cannot_be_changed() -> None:
    with pytest.raises(TypeError):
        parse("session-21-local").fields["User"] = "other"  # type: ignore[index]


def test_event_uid_is_stable_and_distinct() -> None:
    uids = [parse_event(p.read_text(encoding="utf-8")).event_uid for p in FIXTURE_PATHS]
    again = [parse_event(p.read_text(encoding="utf-8")).event_uid for p in FIXTURE_PATHS]

    assert uids == again
    assert len(set(uids)) == len(FIXTURE_PATHS)


def test_event_uid_value_does_not_change_between_versions() -> None:
    # Stored events would be duplicated if this value ever changed.
    assert (
        parse_event(synthetic()).event_uid
        == "2d6fa7861ebf4065b468b09524f17eb08d2270729148314df4cf65913d6ea49a"
    )


@pytest.mark.parametrize(
    "other",
    [
        synthetic(record_id="8"),
        synthetic(time="2026-01-15T10:00:01.1234567Z"),
        synthetic(channel="System"),
        synthetic(computer="OTHER-PC"),
    ],
    ids=["record", "time", "channel", "computer"],
)
def test_event_uid_depends_on_each_part(other: str) -> None:
    assert parse_event(other).event_uid != parse_event(synthetic()).event_uid


def test_event_uid_ignores_how_the_time_is_written() -> None:
    one = parse_event(synthetic(time="2026-01-15T10:00:00.1234560Z"))
    two = parse_event(synthetic(time="2026-01-15T10:00:00.123456000Z"))

    assert one.event_uid == two.event_uid


@pytest.mark.parametrize(
    "xml",
    [
        "",
        "not xml",
        read("security-4625-wrong-pin")[:-20],
        "<Event><System /></Event>",
        "<Other />",
        synthetic(event_id="abc"),
        synthetic(event_id="-1"),
        synthetic(event_id="70000"),
        synthetic(record_id=""),
        synthetic(record_id="9" * 5000),
        synthetic(record_id=str(2**63)),
        synthetic(time="yesterday"),
        synthetic(time="2026-01-15T10:00:00"),
        synthetic(time="0001-01-01T00:00:00+14:00"),
        synthetic(channel=""),
        synthetic(computer=""),
    ],
    ids=[
        "empty",
        "text",
        "truncated",
        "no-namespace",
        "other-root",
        "id-text",
        "id-negative",
        "id-too-big",
        "record-empty",
        "record-huge",
        "record-too-big",
        "time-text",
        "time-without-zone",
        "time-overflow",
        "channel-empty",
        "computer-empty",
    ],
)
def test_rejects_invalid_events(xml: str) -> None:
    with pytest.raises(EventParseError):
        parse_event(xml)


def test_size_limit() -> None:
    padding = MAX_XML_CHARS - len(synthetic())

    assert parse_event(synthetic() + " " * padding)
    with pytest.raises(EventParseError, match="too large"):
        parse_event(synthetic() + " " * (padding + 1))


def test_rejects_document_types() -> None:
    xml = '<!DOCTYPE Event [<!ENTITY a "aaaa">]>' + synthetic(
        data="<EventData><Data>&a;</Data></EventData>"
    )
    with pytest.raises(EventParseError, match="document type"):
        parse_event(xml)


def test_document_type_as_text_is_only_data() -> None:
    # Someone could pick such a user name to make the agent skip the event.
    xml = synthetic(data="<EventData><Data>&lt;!DOCTYPE x&gt;</Data></EventData>")

    assert parse_event(xml).values == ("<!DOCTYPE x>",)


def test_errors_do_not_reveal_content() -> None:
    with pytest.raises(EventParseError) as caught:
        parse_event(synthetic(event_id="private-value"))

    assert "private-value" not in str(caught.value)


@pytest.mark.parametrize("bad", ["\x01", "\x00", "\ufffe", "\ud800", "&#x1;", "&#1;", "&#xFFFF;"])
def test_characters_that_xml_forbids_do_not_hide_an_event(bad: str) -> None:
    # The user name of a failed login is chosen by whoever tries to get in.
    data = f'<EventData><Data Name="TargetUserName">a{bad}b</Data></EventData>'

    assert parse_event(synthetic(data=data)).fields == {"TargetUserName": "a\ufffdb"}


def test_allowed_characters_are_not_changed() -> None:
    data = '<EventData><Data Name="A">\u00e7\t\U0001f600&#233;&amp;#1;</Data></EventData>'

    assert parse_event(synthetic(data=data)).fields == {"A": "\u00e7\t\U0001f600\u00e9&#1;"}
