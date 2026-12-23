"""The log file of the service, which has no console. It must hold no personal data."""

import logging
import time
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOG_FILE = "agent.log"
_MAX_BYTES = 1_000_000
_OLD_FILES = 3


def log_to_file(folder: Path) -> None:
    """Send the log to a file of limited size. The folder must exist."""
    handler = RotatingFileHandler(
        folder / LOG_FILE, maxBytes=_MAX_BYTES, backupCount=_OLD_FILES, encoding="utf-8"
    )
    formatter = logging.Formatter("%(asctime)sZ %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)


def describe(error: BaseException) -> str:
    """The type and place of an error. Its message is left out: it can quote an event."""
    frames = traceback.extract_tb(error.__traceback__)[-3:]
    places = " > ".join(f"{Path(frame.filename).name}:{frame.lineno}" for frame in frames)
    return f"{type(error).__name__} at {places}"
