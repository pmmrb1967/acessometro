"""The main loop, shared by the console and the Windows service."""

import logging
import platform
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event

from acessometro_agent import strings
from acessometro_agent.collectors import Collector, EventLog
from acessometro_agent.config import Config, load_config
from acessometro_agent.notifiers import Sender
from acessometro_agent.notifiers.telegram import Telegram
from acessometro_agent.store import Store
from acessometro_agent.summary import queue_summary

INTERVAL_SECONDS = 10
_PRUNE_EVERY = timedelta(days=1)

_logger = logging.getLogger(__name__)


def serve(data: Path, stop: Event) -> None:
    """Run the agent on this PC with the files in `data`, until `stop` is set."""
    # Imported here so that the tests of the loop do not need Windows.
    from acessometro_agent.collectors.windows_log import WindowsLog
    from acessometro_agent.notifiers.credentials import CredentialsError, load

    config = load_config(data / "config.toml")
    with Store(data / "agent.db") as store:
        sender = None
        try:
            credentials = load(data / "telegram.bin")
        except CredentialsError as error:
            # Detection must go on. The alerts wait in the queue.
            _logger.error("Telegram: %s", error)
        else:
            if credentials is None:
                _logger.warning(strings.TELEGRAM_MISSING)
            else:
                sender = Sender(store, Telegram(credentials.token), credentials.chat_id)
        run(WindowsLog(), store, config, stop, sender)


def run(
    log: EventLog, store: Store, config: Config, stop: Event, sender: Sender | None = None
) -> None:
    """Collect and send until `stop` is set. Without a sender, alerts wait in the queue."""
    collector = Collector(log, store, config)
    computer = platform.node()
    next_prune = datetime.now(UTC)
    while not stop.is_set():
        now = datetime.now(UTC)
        collector.collect(now)
        try:
            if sender is not None:
                # Only with a sender, so that summaries do not pile up without one.
                queue_summary(store, computer, now)
                sender.send_due(now)
            if now >= next_prune:
                store.prune(now)
                next_prune = now + _PRUNE_EVERY
        except sqlite3.Error as error:
            # The next cycle tries again.
            _logger.error("database error (%s)", type(error).__name__)
        stop.wait(INTERVAL_SECONDS)
