"""The main loop, shared by the console and the Windows service."""

import logging
import platform
import sqlite3
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path
from threading import Event

from acessometro_agent import strings
from acessometro_agent.cloud.client import Cloud
from acessometro_agent.cloud.reporter import Reporter
from acessometro_agent.cloud.watch import CloudWatch
from acessometro_agent.collectors import Collector, EventLog
from acessometro_agent.config import Config, load_config
from acessometro_agent.notifiers import Sender
from acessometro_agent.notifiers.telegram import Telegram
from acessometro_agent.power import Power, State
from acessometro_agent.store import Store
from acessometro_agent.summary import queue_summary

INTERVAL_SECONDS = 10
_PRUNE_EVERY = timedelta(days=1)

_logger = logging.getLogger(__name__)


def serve(data: Path, stop: Event, power: Power | None = None) -> None:
    """Run the agent on this PC with the files in `data`, until `stop` is set.

    The service tells `power` when Windows suspends or shuts down.
    """
    # Imported here so that the tests of the loop do not need Windows.
    from acessometro_agent.cloud.identity import FILE, load_identity
    from acessometro_agent.collectors.windows_log import PowerWatch, WindowsLog, newest_power_event
    from acessometro_agent.notifiers.credentials import CredentialsError, load

    config = load_config(data / "config.toml")
    with Store(data / "agent.db") as store:
        sender = None
        telegram = None
        try:
            credentials = load(data / "telegram.bin")
        except CredentialsError as error:
            # Detection must go on. The alerts wait in the queue.
            _logger.error("Telegram: %s", error)
        else:
            if credentials is None:
                _logger.warning(strings.TELEGRAM_MISSING)
            else:
                telegram = Telegram(credentials.token)
                sender = Sender(store, telegram, credentials.chat_id)
        reporter = None
        power_watch = None
        cloud_watch = None
        try:
            identity = load_identity(data / FILE)
        except CredentialsError as error:
            _logger.error("Cloud: %s", error)
        else:
            if identity is not None:
                cloud = Cloud(identity.address)
                power = power or Power()
                reporter = Reporter(store, cloud, identity, version("acessometro-agent"), power)
                power.announce = reporter.announce
                power.newest = newest_power_event
                power_watch = PowerWatch(power.changed)
                if telegram is not None:
                    cloud_watch = CloudWatch(store, power, telegram.answers, platform.node())
        try:
            run(WindowsLog(), store, config, stop, sender, reporter, cloud_watch)
        finally:
            if power_watch is not None:
                power_watch.close()
        # Again, if the first attempt failed. Not when only the service stops: that silence
        # must be noticed.
        if reporter is not None and power is not None and power.state is State.SHUTDOWN:
            reporter.announce()


def run(
    log: EventLog,
    store: Store,
    config: Config,
    stop: Event,
    sender: Sender | None = None,
    reporter: Reporter | None = None,
    cloud_watch: CloudWatch | None = None,
) -> None:
    """Collect and send until `stop` is set. Without a sender, alerts wait in the queue."""
    collector = Collector(log, store, config)
    computer = platform.node()
    next_prune = datetime.now(UTC)
    if reporter is not None:
        reporter.start(next_prune)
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
        if reporter is not None:
            try:
                # Last, so that the cloud never delays the alerts of this cycle.
                answered = reporter.report_due(now)
                if cloud_watch is not None:
                    cloud_watch.check(now, answered)
            except sqlite3.Error as error:
                _logger.error("Cloud: database error (%s)", type(error).__name__)
        stop.wait(INTERVAL_SECONDS)
