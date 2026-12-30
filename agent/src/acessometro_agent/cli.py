"""Console commands."""

import argparse
import logging
import os
import secrets
import sys
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from getpass import getpass
from pathlib import Path
from threading import Event

from acessometro_agent import strings
from acessometro_agent.config import ConfigError
from acessometro_agent.notifiers.telegram import (
    Credentials,
    RejectedError,
    SlowDownError,
    Telegram,
    UnreachableError,
    is_token,
)
from acessometro_agent.runner import serve
from acessometro_agent.store import ChannelStatus, Store, StoreError

_CODE_WAIT_SECONDS = 180


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="acessometro-agent", description=strings.DESCRIPTION)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help=strings.HELP_RUN)
    recent = commands.add_parser("recent", help=strings.HELP_RECENT)
    set_telegram = commands.add_parser("set-telegram", help=strings.HELP_SET_TELEGRAM)
    test_alert = commands.add_parser("test-alert", help=strings.HELP_TEST_ALERT)
    set_cloud = commands.add_parser("set-cloud", help=strings.HELP_SET_CLOUD)
    for command in (run, recent, set_telegram, test_alert, set_cloud):
        command.add_argument("--data", type=Path, default=_default_data(), help=strings.HELP_DATA)
    recent.add_argument("--limit", type=int, default=20, help=strings.HELP_LIMIT)
    set_cloud.add_argument("--address", required=True, help=strings.HELP_ADDRESS)
    set_cloud.add_argument("--replace", action="store_true", help=strings.HELP_REPLACE)
    options = parser.parse_args(arguments)

    try:
        if options.command == "run":
            return _run(options.data)
        if options.command == "set-telegram":
            return _set_telegram(options.data)
        if options.command == "test-alert":
            return _test_alert(options.data)
        if options.command == "set-cloud":
            return _set_cloud(options.data, options.address, options.replace)
        return _recent(options.data, max(options.limit, 1))
    except (UnreachableError, SlowDownError, RejectedError) as error:
        print(strings.TELEGRAM_FAILED.format(error=error), file=sys.stderr)
        return 1
    except (ConfigError, StoreError, OSError) as error:
        print(error, file=sys.stderr)
        return 1


def _default_data() -> Path:
    # The service will use its own protected folder.
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Acessometro"


def _run(data: Path) -> int:
    data.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    print(strings.RUNNING)
    try:
        serve(data, Event())
    except KeyboardInterrupt:
        print(strings.STOPPED)
    return 0


def _set_telegram(data: Path) -> int:
    from acessometro_agent.notifiers.credentials import CredentialsError, save

    token = getpass(strings.ASK_BOT).strip()
    if not is_token(token):
        print(strings.BAD_BOT, file=sys.stderr)
        return 1
    telegram = Telegram(token)
    # Bots are public. The code proves that the chat belongs to whoever runs this.
    code = secrets.token_hex(8)
    print(f"{strings.OPEN_LINK}\n  https://t.me/{telegram.bot_name()}?start={code}")
    print(strings.OR_SEND.format(code=code))
    print(strings.WAITING_CODE)
    deadline = time.monotonic() + _CODE_WAIT_SECONDS
    while (chat_id := telegram.chat_that_sent(code)) is None:
        if time.monotonic() > deadline:
            print(strings.CODE_NOT_SEEN, file=sys.stderr)
            return 1
        time.sleep(2)
    try:
        save(data / "telegram.bin", Credentials(token, chat_id))
    except CredentialsError as error:
        print(error, file=sys.stderr)
        return 1
    print(strings.TELEGRAM_SAVED)
    return 0


def _test_alert(data: Path) -> int:
    from acessometro_agent.notifiers.credentials import CredentialsError, load

    try:
        credentials = load(data / "telegram.bin")
    except CredentialsError as error:
        print(error, file=sys.stderr)
        return 1
    if credentials is None:
        print(strings.TELEGRAM_MISSING)
        return 1
    Telegram(credentials.token).send(credentials.chat_id, strings.TEST_ALERT)
    print(strings.TEST_SENT)
    return 0


def _set_cloud(data: Path, address: str, replace: bool) -> int:
    from acessometro_agent.cloud.identity import FILE, load_identity, save_identity
    from acessometro_agent.cloud.signing import is_address, new_identity
    from acessometro_agent.protected import CredentialsError

    address = address.rstrip("/")
    if not is_address(address):
        print(strings.BAD_ADDRESS, file=sys.stderr)
        return 1
    try:
        # A damaged file also stops here: replacing it means registering the PC again.
        if not replace and load_identity(data / FILE) is not None:
            print(strings.CLOUD_EXISTS, file=sys.stderr)
            return 1
        identity = new_identity(address)
        save_identity(data / FILE, identity)
    except CredentialsError as error:
        print(error, file=sys.stderr)
        return 1
    print(strings.CLOUD_SAVED.format(device=identity.device, public_key=identity.public_key))
    return 0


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
        print(f"\n{strings.WAITING_ALERTS.format(count=store.unsent_count())}")
        print(f"\n{strings.ALERTS}")
        alerts = store.recent_groups(limit)
        for alert in alerts:
            name = strings.RULE_NAMES[alert.rule]
            print(f"  {strings.local_time(alert.first_at)}  {name} ({alert.level}) x{alert.count}")
        if not alerts:
            print(f"  {strings.NO_ALERTS}")
        print(f"\n{strings.EVENTS}")
        events = store.recent_events(limit)
        for event in events:
            # No field values: other people choose the names in them.
            name = strings.EVENT_NAMES.get((event.provider, event.event_id), strings.UNKNOWN_EVENT)
            print(f"  {strings.local_time(event.created_at)}  {name}")
        if not events:
            print(f"  {strings.NO_EVENTS}")
    return 0


def _last_read(status: ChannelStatus, now: datetime) -> str:
    if status.last_ok_at is None:
        return strings.NEVER_READ
    return strings.LAST_READ.format(age=strings.age(now - status.last_ok_at))
