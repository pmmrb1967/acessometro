"""What a report says. Pure functions. The lists are the same as in cloud/ingest/report.ts.

Only what docs/decisions/0009-phase-2-design.md allows leaves the PC: no names, accounts,
addresses or any other text from an event.
"""

import json
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from enum import StrEnum

from acessometro_agent.events import WindowsEvent
from acessometro_agent.rules import AlertGroup, is_browser_check

MAX_ITEMS = 50
_MAX_NUMBER = 1_000_000

_SECURITY = "Microsoft-Windows-Security-Auditing"
_SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager"
_DEFENDER = "Microsoft-Windows-Windows Defender"
_FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security"

EVENT_TYPES = {
    (_SECURITY, 4624): "login",
    (_SECURITY, 4625): "failed_login",
    (_SECURITY, 4720): "account_created",
    (_SECURITY, 4726): "account_deleted",
    (_SECURITY, 4732): "group_member_added",
    (_SECURITY, 4740): "account_locked_out",
    ("Microsoft-Windows-Eventlog", 1102): "security_log_cleared",
    ("Service Control Manager", 7045): "service_installed",
    ("chromoting", 1): "remote_connected",
    ("chromoting", 2): "remote_disconnected",
    ("chromoting", 3): "remote_denied",
    (_SESSIONS, 21): "session_started",
    (_SESSIONS, 24): "session_disconnected",
    (_SESSIONS, 25): "session_reconnected",
    (_DEFENDER, 1116): "threat_detected",
    (_DEFENDER, 5001): "antivirus_off",
    (_FIREWALL, 2003): "firewall_changed",
    (_FIREWALL, 2082): "firewall_changed",
}
LOGS = {
    "Security": "security",
    "System": "system",
    "Application": "application",
    f"{_SESSIONS}/Operational": "sessions",
    f"{_DEFENDER}/Operational": "defender",
    f"{_FIREWALL}/Firewall": "firewall",
}
# 2 = at the PC, 7 = unlock, 10 = RDP, 11 = at the PC without network. Others have no route.
_LOGON_ROUTES = {"2": "local", "7": "local", "10": "rdp", "11": "local"}


class State(StrEnum):
    AWAKE = "awake"
    SHUTDOWN = "shutdown"


def is_reported(event: WindowsEvent) -> bool:
    return (event.provider, event.event_id) in EVENT_TYPES and not is_browser_check(event)


def report_body(
    state: State,
    version: str,
    queue_size: int,
    unreadable: Iterable[str],
    alerts: Sequence[AlertGroup] = (),
    events: Sequence[WindowsEvent] = (),
) -> bytes:
    """`unreadable` has names of channels. `events` must have passed is_reported()."""
    content = {
        "state": state.value,
        "agent_version": version,
        "queue_size": min(queue_size, _MAX_NUMBER),
        "unreadable_logs": [LOGS[channel] for channel in unreadable if channel in LOGS],
        "alerts": [_alert(alert) for alert in alerts],
        "events": [_event(event) for event in events],
    }
    return json.dumps(content, separators=(",", ":")).encode()


def to_time(time: datetime) -> str:
    """The only format that the cloud accepts: UTC with milliseconds."""
    return time.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _alert(alert: AlertGroup) -> dict[str, object]:
    # Not the subject nor the computer: they can hold names.
    return {
        "uid": alert.key,
        "rule": alert.rule,
        "level": alert.level.value,
        "count": min(alert.count, _MAX_NUMBER),
        "first_at": to_time(alert.first_at),
        "last_at": to_time(alert.last_at),
    }


def _event(event: WindowsEvent) -> dict[str, object]:
    content: dict[str, object] = {
        "uid": event.event_uid,
        "type": EVENT_TYPES[event.provider, event.event_id],
        "at": to_time(event.created_at),
    }
    route = _route(event)
    if route is not None:
        content["route"] = route
    return content


def _route(event: WindowsEvent) -> str | None:
    if event.provider == "chromoting":
        return "chrome_remote_desktop"
    if event.provider == _SESSIONS:
        local = event.fields.get("Address", "").upper() in ("", "LOCAL")
        return "local" if local else "rdp"
    if (event.provider, event.event_id) in ((_SECURITY, 4624), (_SECURITY, 4625)):
        return _LOGON_ROUTES.get(event.fields.get("LogonType", ""))
    return None
