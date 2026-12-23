"""The main loop, shared by the console and the Windows service."""

import logging
import platform
import sqlite3
from datetime import UTC, datetime, timedelta
from threading import Event

from acessometro_agent.collectors import Collector, EventLog
from acessometro_agent.config import Config
from acessometro_agent.notifiers import Sender
from acessometro_agent.store import Store
from acessometro_agent.summary import queue_summary

INTERVAL_SECONDS = 10
_PRUNE_EVERY = timedelta(days=1)

_logger = logging.getLogger(__name__)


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
