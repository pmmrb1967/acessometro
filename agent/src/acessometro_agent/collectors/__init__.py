"""Reads the Windows event logs. Only windows_log.py calls Windows."""

from acessometro_agent.collectors.collector import Collector
from acessometro_agent.collectors.sources import (
    SOURCES,
    Bookmark,
    EventLog,
    LogUnavailableError,
    Source,
)

__all__ = ["SOURCES", "Bookmark", "Collector", "EventLog", "LogUnavailableError", "Source"]
