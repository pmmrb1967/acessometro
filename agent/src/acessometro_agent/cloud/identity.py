"""The signing key, the device and the address of the cloud, stored as in protected.py.

The address is with the key so that only an administrator can send the reports elsewhere.
"""

import base64
import json
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from acessometro_agent.cloud.signing import Identity, is_address
from acessometro_agent.protected import ACCESS, damaged, load_secret, save_secret

FILE = "cloud.bin"


def save_identity(path: Path, identity: Identity, access: str = ACCESS) -> None:
    key = base64.b64encode(identity.key.private_bytes_raw()).decode()
    save_secret(path, json.dumps([identity.device, identity.address, key]), access)


def load_identity(path: Path) -> Identity | None:
    text = load_secret(path)
    if text is None:
        return None
    try:
        device, address, key = json.loads(text)
        if not is_address(address):
            raise ValueError
        private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key, validate=True))
        return Identity(str(UUID(device)), address, private)
    except (ValueError, TypeError, AttributeError):
        raise damaged(path) from None
