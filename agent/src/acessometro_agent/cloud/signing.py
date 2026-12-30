"""Signs the reports to the cloud. Pure functions: no network and no files."""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PATH = "/v1/report"

# Only the origin. Plain HTTP is for tests on this PC.
_ADDRESS = re.compile(
    r"(https://[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?|http://127\.0\.0\.1)(:[0-9]{1,5})?"
)


@dataclass(frozen=True, slots=True)
class Identity:
    """Who this PC is for the cloud."""

    device: str
    address: str
    key: Ed25519PrivateKey = field(repr=False)

    @property
    def public_key(self) -> str:
        return base64.b64encode(self.key.public_key().public_bytes_raw()).decode()


def is_address(text: str) -> bool:
    return _ADDRESS.fullmatch(text) is not None


def new_identity(address: str) -> Identity:
    if not is_address(address):
        raise ValueError("not an address")
    return Identity(str(uuid4()), address, Ed25519PrivateKey.generate())


def sign(
    identity: Identity, body: bytes, now: datetime, nonce: str | None = None
) -> dict[str, str]:
    """The headers of one report. Sending it again needs new ones: each nonce works once."""
    time = now.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    nonce = nonce or secrets.token_urlsafe(16)
    signature = identity.key.sign(_message(identity.device, time, nonce, body))
    return {
        "X-Device": identity.device,
        "X-Time": time,
        "X-Nonce": nonce,
        "X-Signature": base64.b64encode(signature).decode(),
    }


def _message(device: str, time: str, nonce: str, body: bytes) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    lines = ["acessometro-report-v1", "POST", PATH, device, time, nonce, digest]
    return "\n".join(lines).encode()
