"""Console commands."""

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event

from acessometro_agent import strings
from acessometro_agent.config import Config, ConfigError, parse_config
from acessometro_agent.store import ChannelStatus, Store, StoreError


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="acessometro-agent", description=strings.DESCRIPTION)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help=strings.HELP_RUN)
    recent = commands.add_parser("recent", help=strings.HELP_RECENT)
    for command in (run, recent):
        command.add_argument("--data", type=Path, default=_default_data(), help=strings.HELP_DATA)
    recent.add_argument("--limit", type=int, default=20, help=strings.HELP_LIMIT)
    options = parser.parse_args(arguments)

    try:
        if options.command == "run":
            return _run(options.data)
        return _recent(options.data, max(options.limit, 1))
    except (ConfigError, StoreError, OSError) as error:
        print(error, file=sys.stderr)
        return 1


def _default_data() -> Path:
    # The service will use its own protected folder.
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Acessometro"


def _run(data: Path) -> int:
    # Imported here so that the other commands and the tests do not need Windows.
    from acessometro_agent.collectors.windows_log import WindowsLog
    from acessometro_agent.runner import run

    config = _config(data / "config.toml")
    data.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    with Store(data / "agent.db") as store:
        print(strings.RUNNING)
        try:
            run(WindowsLog(), store, config, Event())
        except KeyboardInterrupt:
            print(strings.STOPPED)
    return 0


def _config(path: Path) -> Config:
    if not path.exists():
        return Config()
    # "-sig": Notepad and PowerShell may add a byte order mark.
    return parse_config(path.read_text(encoding="utf-8-sig"))


def _recent(data: Path, limit: int) -> int:
    path = data / "agent.db"
    if not path.exists():
        print(strings.NO_DATA)
        return 1
    with Store(path) as store:
        now = datetime.now(UTC)
        print(strings.CHANNELS)
        for status in store.channel_statuses():
            print(f"  {status.channel}: {status.error or strings.OK}, {_last_read(status, now)}")
        print(f"\n{strings.ALERTS}")
        alerts = store.recent_groups(limit)
        for alert in alerts:
            name = strings.RULE_NAMES[alert.rule]
            print(f"  {_local(alert.first_at)}  {name} ({alert.level}) x{alert.count}")
        if not alerts:
            print(f"  {strings.NO_ALERTS}")
        print(f"\n{strings.EVENTS}")
        events = store.recent_events(limit)
        for event in events:
            # No field values: other people choose the names in them.
            name = strings.EVENT_NAMES.get((event.provider, event.event_id), strings.UNKNOWN_EVENT)
            print(f"  {_local(event.created_at)}  {name}")
        if not events:
            print(f"  {strings.NO_EVENTS}")
    return 0


def _local(time: datetime) -> str:
    return time.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _last_read(status: ChannelStatus, now: datetime) -> str:
    if status.last_ok_at is None:
        return strings.NEVER_READ
    return strings.LAST_READ.format(age=_age(now - status.last_ok_at))


def _age(age: timedelta) -> str:
    seconds = max(int(age.total_seconds()), 0)
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return f"{seconds // size} {unit}"
    return f"{seconds} s"
