"""Settings read from a TOML file. A mistake is an error, never a silent default."""

import tomllib
from dataclasses import dataclass, fields
from datetime import timedelta
from pathlib import Path


class ConfigError(ValueError):
    """The configuration file is not valid."""


@dataclass(frozen=True, slots=True)
class Config:
    failed_logins: int = 5
    failed_logins_minutes: int = 10
    success_minutes: int = 10
    group_minutes: int = 30

    @property
    def failed_logins_window(self) -> timedelta:
        return timedelta(minutes=self.failed_logins_minutes)

    @property
    def success_window(self) -> timedelta:
        return timedelta(minutes=self.success_minutes)

    @property
    def group_window(self) -> timedelta:
        return timedelta(minutes=self.group_minutes)

    @property
    def history(self) -> timedelta:
        """How far back the rules need events: the failures of R1 and then the wait of R2."""
        return self.failed_logins_window + self.success_window


_MAXIMUM = {"failed_logins": 100}
_MAXIMUM_MINUTES = 24 * 60


def load_config(path: Path) -> Config:
    if not path.exists():
        return Config()
    # "-sig": Notepad and PowerShell may add a byte order mark.
    return parse_config(path.read_text(encoding="utf-8-sig"))


def parse_config(text: str) -> Config:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"the file is not valid TOML: {error}") from None
    rules = document.pop("rules", {})
    if document or not isinstance(rules, dict):
        raise ConfigError("the file may only have a [rules] section")

    known = {field.name for field in fields(Config)}
    for name, value in rules.items():
        if name not in known:
            raise ConfigError(f"unknown setting: {name}")
        maximum = _MAXIMUM.get(name, _MAXIMUM_MINUTES)
        # type() and not isinstance(): true would count as the number 1.
        if type(value) is not int or not 1 <= value <= maximum:
            raise ConfigError(f"{name} must be a whole number from 1 to {maximum}")
    return Config(**rules)
