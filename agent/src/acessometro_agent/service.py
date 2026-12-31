"""Windows service. Started by Windows with: python -m acessometro_agent.service"""

import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from threading import Event
from typing import Any

import pywintypes
import servicemanager
import win32service
import win32serviceutil

from acessometro_agent import strings
from acessometro_agent.logs import describe, log_to_file
from acessometro_agent.power import Power
from acessometro_agent.runner import serve

SERVICE_NAME = "Acessometro"

_NOT_STARTED_BY_WINDOWS = 1063  # ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
# One request to Telegram may be under way.
_STOP_WAIT_MS = 30_000
_SUSPEND = 4  # PBT_APMSUSPEND
_RESUME = 18  # PBT_APMRESUMEAUTOMATIC

_logger = logging.getLogger(__name__)


def data_folder() -> Path:
    """Created by the installer, because its permissions protect what is inside."""
    return Path(os.environ["PROGRAMDATA"]) / SERVICE_NAME


class AgentService(win32serviceutil.ServiceFramework):  # type: ignore[misc]
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = strings.SERVICE_DISPLAY_NAME

    def __init__(self, arguments: Sequence[str]) -> None:
        super().__init__(arguments)
        self._stop = Event()
        self._power = Power()

    def GetAcceptedControls(self) -> int:
        accepted = int(super().GetAcceptedControls())
        # At the normal notice of a shutdown the network is already stopping. This one is earlier.
        accepted |= int(win32service.SERVICE_ACCEPT_PRESHUTDOWN)
        return accepted | int(win32service.SERVICE_ACCEPT_POWEREVENT)

    # Windows calls these from another thread.

    def SvcStop(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, _STOP_WAIT_MS)
        self._stop.set()

    def SvcShutdown(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, _STOP_WAIT_MS)
        # Here, because the main loop may be busy with a request to Telegram.
        self._power.shutting_down()
        self.SvcStop()

    def SvcOtherEx(self, control: int, event_type: int, data: Any) -> None:
        if control == win32service.SERVICE_CONTROL_PRESHUTDOWN:
            self.SvcShutdown()
        # With Fast Startup, "Shut down" suspends the services and never calls SvcShutdown.
        if control != win32service.SERVICE_CONTROL_POWEREVENT:
            return
        if event_type == _SUSPEND:
            self._power.suspended()
        elif event_type == _RESUME:
            self._power.resumed()

    def SvcDoRun(self) -> None:
        if not run_service(data_folder(), self._stop, self._power):
            # Ending without telling Windows is what makes it start the service again.
            os._exit(1)


def run_service(data: Path, stop: Event, power: Power | None = None) -> bool:
    """Run until `stop` is set. Returns False if the agent failed."""
    try:
        log_to_file(data)
        _logger.info("started")
        serve(data, stop, power)
        _logger.info("stopped")
        return True
    except Exception as error:
        _logger.critical("failed: %s", describe(error))
        return False
    finally:
        logging.shutdown()


def main() -> int:
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(AgentService)
    try:
        servicemanager.StartServiceCtrlDispatcher()
    except pywintypes.error as error:
        if error.winerror != _NOT_STARTED_BY_WINDOWS:
            raise
        print(strings.ONLY_WINDOWS_STARTS_IT, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
