"""The main loop, shared by the console and the Windows service."""

import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from threading import Event

from acessometro_agent.collectors import Collector, EventLog
from acessometro_agent.config import Config
from acessometro_agent.store import Store

INTERVAL_SECONDS = 10
_PRUNE_EVERY = timedelta(days=1)

_logger = logging.getLogger(__name__)


def run(log: EventLog, store: Store, config: Config, stop: Event) -> None:
    """Collect until `stop` is set."""
    collector = Collector(log, store, config)
    next_prune = datetime.now(UTC)
    while not stop.is_set():
        now = datetime.now(UTC)
        collector.collect(now)
        if now >= next_prune:
            try:
                store.prune(now)
            except sqlite3.Error as error:
                _logger.error("could not delete old data (%s)", type(error).__name__)
            next_prune = now + _PRUNE_EVERY
        stop.wait(INTERVAL_SECONDS)
