"""All the text shown to the user, in the console and in messages."""

from datetime import datetime, timedelta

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

LEVEL_NAMES = {
    "critical": "\U0001f534 CRITICAL",
    "warning": "\u26a0\ufe0f WARNING",
    "info": "\u2139\ufe0f INFO",
}
ALERT_DEVICE = "Device: {device}"
ALERT_TIME = "Time: {time}"
ALERT_LATE = "Late alert: it happened {age} ago"
SUMMARY_TITLE = "\U0001f4cb Daily summary"
SUMMARY_FROM = "From: {time}"
SUMMARY_TO = "To: {time}"
SUMMARY_ALERTS = "Alerts:"
SUMMARY_NO_ALERTS = "Alerts: none"
SUMMARY_ALERT = "- {name} x{count}"
SUMMARY_LOGINS = "Logins: {count}"
SUMMARY_SERVICES = "New services: {count}"
SUMMARY_ALL_READ = "\u2705 All Windows logs are being read."
SUMMARY_UNREAD = "\u26a0\ufe0f Not being read, so nothing in it is detected:"
SUMMARY_CHANNEL = "- {channel}"
SUMMARY_LATE = "Late summary: it was made {age} ago"
CLOUD_LOST = "No contact with the cloud"
CLOUD_BACK = "\u2705 The cloud answers again"
CLOUD_SINCE = "Without contact since: {time}"
CLOUD_UNTIL = "Until: {time}"
CLOUD_LOST_MEANS = "Until it returns, nobody notices if this agent stops."
CLOUD_LATE = "Late message: it was made {age} ago"
TEST_ALERT = "\u2705 TEST: Acessometro can send alerts to this chat."

DESCRIPTION = "Detects access and sensitive changes on this PC."
HELP_RUN = "read events in this console until Ctrl+C"
HELP_RECENT = "show the latest stored alerts and events"
HELP_SET_TELEGRAM = "connect the agent to your Telegram bot"
HELP_TEST_ALERT = "send a test message to Telegram"
HELP_SET_CLOUD = "create the key that signs the reports to the cloud"
HELP_ADDRESS = "address of the cloud, such as https://example.workers.dev"
HELP_REPLACE = "replace the key that exists: the PC must then be registered again"
HELP_DATA = "folder with the database and config.toml"
HELP_LIMIT = "how many alerts and events to show"

BAD_ADDRESS = "The address must be https://name, without anything after the name."
CLOUD_EXISTS = (
    "This PC already has a key. With --replace it gets a new one, and the cloud refuses its "
    "reports until it is registered again."
)
CLOUD_SAVED = """Key created. Register this PC in the cloud with these values, which are not secret.
  Device:     {device}
  Public key: {public_key}"""
ASK_BOT = "Bot token (hidden, right-click to paste): "
BAD_BOT = "That does not look like a bot token. Nothing was saved."
OPEN_LINK = "Open this link on the phone or PC where you use Telegram and press Start:"
OR_SEND = "Or send this code to the bot: {code}"
WAITING_CODE = "Waiting up to 3 minutes..."
CODE_NOT_SEEN = "The code did not arrive. Nothing was saved. Run the command again."
TELEGRAM_SAVED = "Connected. Check it with: acessometro-agent test-alert"
TELEGRAM_MISSING = "Telegram is not set up. Run: acessometro-agent set-telegram"
TELEGRAM_FAILED = "Telegram: {error}"
TEST_SENT = "Sent. Check your phone."
WAITING_ALERTS = "Alerts waiting to be sent: {count}"

SERVICE_DISPLAY_NAME = "Acessometro security agent"
ONLY_WINDOWS_STARTS_IT = "This is the Windows service. In a console use: acessometro-agent run"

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


def local_time(time: datetime) -> str:
    """In the time zone of the PC."""
    return time.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def age(duration: timedelta) -> str:
    seconds = max(int(duration.total_seconds()), 0)
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return f"{seconds // size} {unit}"
    return f"{seconds} s"
