"""The repository is public: fixtures may only hold these fictional values."""

import re
from pathlib import Path

import pytest

from acessometro_agent.events import parse_event

FIXTURE_PATHS = sorted((Path(__file__).parent / "fixtures").glob("*.xml"))

ALLOWED_ACCOUNTS = {"testuser", "acessometro-test", "TEST-PC$", "TEST-PC", "SYSTEM", "WORKGROUP"}
ALLOWED_WELL_KNOWN = {
    "-",
    "",
    "Administrators",
    "Builtin",
    "LocalSystem",
    "NT AUTHORITY",
    "Window Manager",
}
ALLOWED_MACHINE_SID = "S-1-5-21-1000000001-1000000002-1000000003-"
ALLOWED_IPS = {"203.0.113.10", "198.51.100.20", "127.0.0.1"}
ALLOWED_EMAILS = {"user@example.com"}

ACCOUNT_FIELD = re.compile(r"(UserName|DomainName|AccountName|WorkstationName|^User)$")


@pytest.mark.parametrize("path", FIXTURE_PATHS, ids=lambda p: p.stem)
def test_fixture_is_anonymous(path: Path) -> None:
    xml = path.read_text(encoding="utf-8")
    event = parse_event(xml)

    assert event.computer == "TEST-PC"
    assert event.created_at.date().isoformat() == "2026-01-15"
    for name, value in event.fields.items():
        if ACCOUNT_FIELD.search(name):
            parts = set(value.split("\\"))
            assert parts <= ALLOWED_ACCOUNTS | ALLOWED_WELL_KNOWN, name

    sids = re.findall(r"S-1-5-21-[\d-]+", xml)
    assert all(sid.startswith(ALLOWED_MACHINE_SID) for sid in sids)
    assert set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", xml)) <= ALLOWED_IPS
    assert set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", xml)) <= ALLOWED_EMAILS
    assert not re.search(r"\\Users\\(?!testuser\b)", xml, re.IGNORECASE)
