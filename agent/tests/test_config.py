from datetime import timedelta
from pathlib import Path

import pytest

from acessometro_agent.config import Config, ConfigError, parse_config


def test_empty_file_gives_the_defaults() -> None:
    assert parse_config("") == Config()


def test_example_file_shows_the_defaults() -> None:
    example = Path(__file__).parent.parent / "config.example.toml"

    assert parse_config(example.read_text(encoding="utf-8")) == Config()


def test_values_can_be_changed() -> None:
    config = parse_config("[rules]\nfailed_logins = 3\ngroup_minutes = 60")

    assert config.failed_logins == 3
    assert config.group_window == timedelta(hours=1)
    assert config.failed_logins_minutes == 10


@pytest.mark.parametrize(
    "text",
    [
        "[rules",
        "rules = 1",
        "[other]",
        "[rules]\nunknown = 1",
        "[rules]\nfailed_logins = 0",
        "[rules]\nfailed_logins = -5",
        "[rules]\nfailed_logins = 5.5",
        "[rules]\nfailed_logins = true",
        '[rules]\nfailed_logins = "5"',
        "[rules]\nfailed_logins = 101",
        "[rules]\ngroup_minutes = 1441",
    ],
)
def test_mistakes_are_rejected_instead_of_ignored(text: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(text)
