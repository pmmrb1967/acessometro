"""R1 to R4: who gets in, and who tries to."""

import re
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from datetime import datetime, timedelta

from acessometro_agent.config import Config
from acessometro_agent.events import WindowsEvent
from acessometro_agent.rules.model import Detection, Level, detection

_SECURITY = "Microsoft-Windows-Security-Auditing"
_SESSIONS = "Microsoft-Windows-TerminalServices-LocalSessionManager"
_CHROMOTING = "chromoting"

_SYSTEM_SID = "S-1-5-18"
# Local or domain accounts, and Microsoft Entra accounts. Windows itself uses others.
_PERSON_SIDS = ("S-1-5-21-", "S-1-12-1-")
_INTERACTIVE = "2"
_BATCH_AND_SERVICE = {"4", "5"}
_ACCOUNT_RESTRICTION = "0xc000006e"
_CODE_OF_A_BAD_GUESS = "0xc000006a"
# Only administrators can write in these folders, so another program cannot pose as these.
_BROWSER = re.compile(
    r"c:\\program files( \(x86\))?\\"
    r"(google\\chrome\\application\\chrome|microsoft\\edge\\application\\msedge)\.exe"
)
# Between the two events that Windows writes when an administrator signs in.
_TOKEN_PAIR = timedelta(seconds=5)


def access_rules(events: Sequence[WindowsEvent], config: Config) -> Iterator[Detection]:
    """`events` must be in time order."""
    yield from _logins(events, config)
    for event in events:
        yield from _remote(event)


def _logins(events: Sequence[WindowsEvent], config: Config) -> Iterator[Detection]:
    failures: deque[datetime] = deque()
    last_burst: datetime | None = None
    for event in events:
        if _is_failed_login(event):
            failures.append(event.created_at)
            while event.created_at - failures[0] > config.failed_logins_window:
                failures.popleft()
            if len(failures) >= config.failed_logins:
                last_burst = event.created_at
                yield detection("R1", Level.CRITICAL, event)
        elif (
            last_burst is not None
            and event.created_at - last_burst <= config.success_window
            and is_login(event)
            and not _is_second_token(event, events)
        ):
            yield detection("R2", Level.CRITICAL, event)


def _is_failed_login(event: WindowsEvent) -> bool:
    if (event.provider, event.event_id) != (_SECURITY, 4625):
        return False
    return not is_browser_check(event)


def is_browser_check(event: WindowsEvent) -> bool:
    """A failed login that nobody tried."""
    return (event.provider, event.event_id) == (_SECURITY, 4625) and _checks_password(event.fields)


def _checks_password(fields: Mapping[str, str]) -> bool:
    """Chrome and Edge test for a blank password, in the session of the user.

    The same codes from the network or the lock screen still count.
    """
    if fields.get("LogonType") != _INTERACTIVE or not fields.get("SubjectUserSid", "").startswith(
        _PERSON_SIDS
    ):
        return False
    code = fields.get("SubStatus", "").lower()
    if code == _ACCOUNT_RESTRICTION:
        return True
    # With a password on the account, the check looks like a wrong password. Somebody
    # guessing gives the same code, so everything else must match too.
    user = fields.get("SubjectUserName", "").lower()
    return (
        code == _CODE_OF_A_BAD_GUESS
        and fields.get("LogonProcessName", "").strip() == "Advapi"
        and user != ""
        and fields.get("TargetUserName", "").lower() == user
        and _BROWSER.fullmatch(fields.get("ProcessName", "").lower()) is not None
    )


def is_login(event: WindowsEvent) -> bool:
    """A person got in. After R1 it is better to include too much than too little."""
    return (
        (event.provider, event.event_id) == (_SECURITY, 4624)
        and event.fields.get("LogonType") not in _BATCH_AND_SERVICE
        and event.fields.get("TargetUserSid", "").startswith(_PERSON_SIDS)
    )


def count_logins(events: Sequence[WindowsEvent]) -> int:
    """How many times a person got in. `events` must be in time order."""
    count = 0
    seen: dict[str, datetime] = {}
    for event in filter(is_login, events):
        first = seen.get(event.fields.get("TargetLinkedLogonId", "0x0"))
        if first is None or event.created_at - first > _TOKEN_PAIR:
            count += 1
        seen[event.fields.get("TargetLogonId", "")] = event.created_at
    return count


def _is_second_token(event: WindowsEvent, events: Sequence[WindowsEvent]) -> bool:
    """Windows writes two events when an administrator signs in, linked to each other."""
    linked = event.fields.get("TargetLinkedLogonId", "0x0")
    return linked != "0x0" and any(
        other.fields.get("TargetLogonId") == linked
        and is_login(other)
        and timedelta(0) <= event.created_at - other.created_at <= _TOKEN_PAIR
        and (other.created_at, other.record_id) < (event.created_at, event.record_id)
        for other in events
    )


def _remote(event: WindowsEvent) -> Iterator[Detection]:
    match (event.provider, event.event_id):
        case (provider, 1) if provider == _CHROMOTING:
            yield detection("R3", Level.WARNING, event, f"chromoting:{_google_account(event)}")
        case (provider, 3) if provider == _CHROMOTING:
            # No subject: whoever is denied chooses the account, and must not be able
            # to cause one alert per account.
            yield detection("R4", Level.WARNING, event)
        case (provider, 21 | 25) if provider == _SESSIONS:
            # Any address that is not "LOCAL" counts, also 127.0.0.1 (a tunnel).
            if event.fields.get("Address", "").upper() not in ("", "LOCAL"):
                user = event.fields.get("User", "").lower()
                yield detection("R3", Level.WARNING, event, f"rdp:{user}")


def _google_account(event: WindowsEvent) -> str:
    """The only field is "account/session". If that changes, alert without the account."""
    if len(event.values) != 1:
        return ""
    return event.values[0].partition("/")[0].lower()
