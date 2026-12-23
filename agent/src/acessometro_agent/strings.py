"""All the text shown to the user."""

EVENT_NAMES = {
    ("Microsoft-Windows-Security-Auditing", 4624): "Login",
    ("Microsoft-Windows-Security-Auditing", 4625): "Failed login",
    ("Microsoft-Windows-Security-Auditing", 4720): "Account created",
    ("Microsoft-Windows-Security-Auditing", 4726): "Account deleted",
    ("Microsoft-Windows-Security-Auditing", 4732): "Account added to a group",
    ("Microsoft-Windows-Security-Auditing", 4740): "Account locked out",
    ("Microsoft-Windows-Eventlog", 1102): "Security log cleared",
    ("Service Control Manager", 7045): "Service installed",
    ("chromoting", 1): "Chrome Remote Desktop: connected",
    ("chromoting", 2): "Chrome Remote Desktop: disconnected",
    ("chromoting", 3): "Chrome Remote Desktop: denied",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 21): "Session started",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 24): "Session disconnected",
    ("Microsoft-Windows-TerminalServices-LocalSessionManager", 25): "Session reconnected",
    ("Microsoft-Windows-Windows Defender", 1116): "Threat detected",
    ("Microsoft-Windows-Windows Defender", 5001): "Antivirus protection turned off",
    ("Microsoft-Windows-Windows Firewall With Advanced Security", 2003): "Firewall setting changed",
    ("Microsoft-Windows-Windows Firewall With Advanced Security", 2082): "Firewall setting changed",
}
RULE_NAMES = {
    "R1": "Repeated failed logins",
    "R2": "Login after repeated failures",
    "R3": "Remote connection",
    "R4": "Remote access denied",
    "R5": "New account",
    "R6": "New administrator",
    "R7": "Protection turned off",
    "R8": "Security log cleared",
    "R9": "Threat detected",
    "R10": "New service",
}
UNKNOWN_EVENT = "Other event"

DESCRIPTION = "Detects access and sensitive changes on this PC."
HELP_RUN = "read events in this console until Ctrl+C"
HELP_RECENT = "show the latest stored alerts and events"
HELP_DATA = "folder with the database and config.toml"
HELP_LIMIT = "how many alerts and events to show"

RUNNING = "Reading events. Press Ctrl+C to stop."
STOPPED = "Stopped."
NO_DATA = "No data yet. Start the agent with: acessometro-agent run"
CHANNELS = "Channels"
EVENTS = "Latest events"
ALERTS = "Latest alerts"
NO_ALERTS = "No alerts yet."
NO_EVENTS = "No events stored yet."
OK = "ok"
NEVER_READ = "never read"
LAST_READ = "last read {age} ago"
