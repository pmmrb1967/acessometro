import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest

from acessometro_agent.cli import main
from acessometro_agent.events import parse_event
from acessometro_agent.notifiers import credentials
from acessometro_agent.rules import AlertGroup, Level
from acessometro_agent.store import Store

FIXTURES = Path(__file__).parent / "fixtures"


def test_recent_without_data_creates_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = tmp_path / "data"

    assert main(["recent", "--data", str(data)]) == 1
    assert "No data yet" in capsys.readouterr().out
    assert not data.exists()


def test_recent_shows_events_and_the_age_of_the_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = datetime.now(UTC)
    with Store(tmp_path / "agent.db") as store:
        for path in FIXTURES.glob("*.xml"):
            store.add_events([parse_event(path.read_text(encoding="utf-8"))])
        store.save_group(
            AlertGroup("k", "R1", Level.CRITICAL, "TEST-PC", "private-subject", now, now, 4)
        )
        store.set_channel_status("Application", now - timedelta(hours=3), None)
        store.set_channel_status("Security", now, "access denied")

    assert main(["recent", "--data", str(tmp_path), "--limit", "50"]) == 0
    out = capsys.readouterr().out
    assert "Repeated failed logins (critical) x4" in out
    assert "private-subject" not in out
    assert "Failed login" in out
    assert "Chrome Remote Desktop: connected" in out
    assert "last read 3 h ago" in out
    assert "Security: access denied, never read" in out
    # Names chosen by other people are not printed.
    assert "testuser" not in out
    assert "example.com" not in out


def test_run_rejects_a_bad_configuration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "config.toml").write_text("[rules]\nfailed_logins = 0", encoding="utf-8")

    assert main(["run", "--data", str(tmp_path)]) == 1
    assert "failed_logins must be" in capsys.readouterr().err


TOKEN = "123456789:" + "FAKE-token_" * 3 + "xx"


class FakeTelegram:
    sent: ClassVar[list[tuple[int, str]]] = []

    def __init__(self, token: str) -> None:
        assert token == TOKEN

    def bot_name(self) -> str:
        return "test_bot"

    def chat_that_sent(self, code: str) -> int | None:
        return 42

    def send(self, chat_id: int, text: str) -> None:
        self.sent.append((chat_id, text))


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows DPAPI")
def test_set_telegram_then_test_alert(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("acessometro_agent.cli.Telegram", FakeTelegram)
    monkeypatch.setattr("acessometro_agent.cli.getpass", lambda _: f" {TOKEN} ")
    # The real permissions need an administrator.
    monkeypatch.setattr(credentials.save, "__defaults__", ("D:P(A;;FA;;;OW)",))

    assert main(["test-alert", "--data", str(tmp_path)]) == 1
    assert "set-telegram" in capsys.readouterr().out
    assert main(["set-telegram", "--data", str(tmp_path)]) == 0
    assert main(["test-alert", "--data", str(tmp_path)]) == 0

    output = capsys.readouterr()
    assert "https://t.me/test_bot?start=" in output.out
    assert TOKEN not in output.out + output.err
    assert [chat for chat, _ in FakeTelegram.sent] == [42]
    assert "TEST" in FakeTelegram.sent[0][1]


def test_set_telegram_rejects_what_is_not_a_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("acessometro_agent.cli.getpass", lambda _: "wrong/../secret")

    assert main(["set-telegram", "--data", str(tmp_path)]) == 1
    output = capsys.readouterr()
    assert "does not look like" in output.err
    assert "secret" not in output.err + output.out
