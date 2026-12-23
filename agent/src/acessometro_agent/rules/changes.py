"""R5 to R10: sensitive changes. Each one depends on a single event."""

from collections.abc import Iterable, Iterator

from acessometro_agent.events import WindowsEvent
from acessometro_agent.rules.model import Detection, Level, detection

_SECURITY = "Microsoft-Windows-Security-Auditing"
_EVENTLOG = "Microsoft-Windows-Eventlog"
_DEFENDER = "Microsoft-Windows-Windows Defender"
_FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security"
_SERVICES = "Service Control Manager"

_ADMINISTRATORS_SID = "S-1-5-32-544"
_FIREWALL_ENABLED = "1"  # SettingType
_OFF = "00000000"  # SettingValue. SettingValueString changes with the Windows language


def change_rules(events: Iterable[WindowsEvent]) -> Iterator[Detection]:
    for event in events:
        found = _change(event)
        if found is not None:
            yield found


def _change(event: WindowsEvent) -> Detection | None:
    fields = event.fields
    source = (event.provider, event.event_id)
    if source == (_SECURITY, 4720):
        return detection("R5", Level.CRITICAL, event, fields.get("TargetSid", ""))
    if source == (_SECURITY, 4732) and fields.get("TargetSid") == _ADMINISTRATORS_SID:
        return detection("R6", Level.CRITICAL, event, fields.get("MemberSid", ""))
    if source == (_DEFENDER, 5001):
        return detection("R7", Level.CRITICAL, event, "antivirus")
    if (
        source in ((_FIREWALL, 2082), (_FIREWALL, 2003))
        and fields.get("SettingType") == _FIREWALL_ENABLED
        and fields.get("SettingValue") == _OFF
    ):
        # One subject for all profiles: turning them all off writes several events.
        return detection("R7", Level.CRITICAL, event, "firewall")
    if source == (_EVENTLOG, 1102):
        return detection("R8", Level.CRITICAL, event)
    if source == (_DEFENDER, 1116):
        return detection("R9", Level.CRITICAL, event, fields.get("Threat ID", ""))
    if source == (_SERVICES, 7045):
        return detection("R10", Level.INFO, event, fields.get("ServiceName", "").lower())
    return None
