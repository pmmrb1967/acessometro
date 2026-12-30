"""Sends one report. No retries: that is the work of the reporter."""

from collections.abc import Mapping
from datetime import datetime

import httpx

from acessometro_agent.cloud.signing import PATH


class CloudError(Exception):
    """The cloud could not be reached or failed. Worth trying again soon."""


class RefusedError(CloudError):
    """The cloud refuses this PC, or does not know the address. Somebody has to act."""


class InvalidReportError(Exception):
    """The cloud read the report and does not accept what it says."""


class WrongClockError(Exception):
    def __init__(self, server_time: datetime) -> None:
        super().__init__("the clock is wrong")
        self.server_time = server_time


class Cloud:
    def __init__(self, address: str, transport: httpx.BaseTransport | None = None) -> None:
        self._url = address + PATH
        # trust_env=False: a proxy set in the environment must not receive the reports.
        self._client = httpx.Client(timeout=5, trust_env=False, transport=transport)

    def send(self, body: bytes, headers: Mapping[str, str], timeout: float = 5) -> None:
        """Returns only if everything was stored."""
        try:
            response = self._client.post(self._url, content=body, headers=headers, timeout=timeout)
        except httpx.HTTPError as error:
            raise CloudError(f"unreachable ({type(error).__name__})") from None
        code = response.status_code
        if code == 200:
            return
        if code == 409:
            raise WrongClockError(_server_time(response))
        if code in (400, 413):
            raise InvalidReportError
        if code in (401, 403, 404):
            raise RefusedError(f"refused ({code})")
        raise CloudError(f"failed (HTTP {code})")


def _server_time(response: httpx.Response) -> datetime:
    try:
        time = datetime.fromisoformat(response.json()["server_time"])
    except (ValueError, KeyError, TypeError):
        raise CloudError("failed (unknown answer)") from None
    if time.tzinfo is None:
        raise CloudError("failed (unknown answer)")
    return time
