"""Keeps secrets on disk, for the service and administrators only.

Windows (DPAPI) encrypts them for this PC, so a stolen copy is useless elsewhere. On this PC
the permissions of the file protect them, because any program here could decrypt them.
"""

from pathlib import Path

import pywintypes
import win32con
import win32crypt
import win32file
import win32security

# CRYPTPROTECT_UI_FORBIDDEN and CRYPTPROTECT_LOCAL_MACHINE
_NO_PROMPTS = 0x1
_THIS_PC = 0x4

# Windows derives it from the name of the service. See it with: sc showsid Acessometro
SERVICE_SID = "S-1-5-80-2424373317-869009065-3565314338-712012911-3794911830"
# Owner: Administrators, because an owner can always change the permissions.
# Nothing inherited (P), full access for Administrators and read for the service.
ACCESS = f"O:BAD:P(A;;FA;;;BA)(A;;FR;;;{SERVICE_SID})"

_INVALID_OWNER = 1307
_ACCESS_DENIED = 5


class CredentialsError(Exception):
    """The file cannot be used by this account, or is damaged."""


def damaged(path: Path) -> CredentialsError:
    return CredentialsError(f"{path.name} is damaged or belongs to another account")


def save_secret(path: Path, text: str, access: str) -> None:
    encrypted = win32crypt.CryptProtectData(
        text.encode(), None, None, None, None, _NO_PROMPTS | _THIS_PC
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    # Replaced in one step, so that a failure never leaves half a file.
    temporary = path.with_suffix(".tmp")
    try:
        temporary.unlink(missing_ok=True)
        _create(temporary, encrypted, access)
        temporary.replace(path)
    except (pywintypes.error, PermissionError) as error:
        if error.winerror in (_INVALID_OWNER, _ACCESS_DENIED):
            raise CredentialsError(f"only an administrator can write {path.name}") from None
        raise CredentialsError(
            f"could not write {path.name} (Windows error {error.winerror})"
        ) from None


def _create(path: Path, content: bytes, access: str) -> None:
    """Create a new file that has its permissions from the first moment."""
    security = win32security.SECURITY_ATTRIBUTES()
    security.SECURITY_DESCRIPTOR = (
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            access, win32security.SDDL_REVISION_1
        )
    )
    file = win32file.CreateFile(
        str(path),
        win32con.GENERIC_WRITE,
        0,
        security,
        win32con.CREATE_NEW,
        win32con.FILE_ATTRIBUTE_NORMAL,
        None,
    )
    try:
        win32file.WriteFile(file, content)
        win32file.FlushFileBuffers(file)
    finally:
        file.Close()


def load_secret(path: Path) -> str | None:
    """The text, or None if there is no file."""
    try:
        encrypted = path.read_bytes()
    except FileNotFoundError:
        return None
    except PermissionError:
        raise CredentialsError(f"only an administrator can read {path.name}") from None
    try:
        _, text = win32crypt.CryptUnprotectData(encrypted, None, None, None, _NO_PROMPTS)
        return str(text, "utf-8")
    except (pywintypes.error, ValueError):
        raise damaged(path) from None
