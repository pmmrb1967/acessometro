import base64
import json
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from acessometro_agent.cloud.signing import Identity, is_address, new_identity, sign

if sys.platform != "win32":
    pytest.skip("needs Windows", allow_module_level=True)

from acessometro_agent import protected
from acessometro_agent.cli import main
from acessometro_agent.cloud import identity as stored

# Shared with the tests of the cloud, so that both sides must agree.
EXAMPLE = json.loads(
    (Path(__file__).parents[2] / "cloud/test/signed-report.json").read_text(encoding="utf-8")
)
ADDRESS = "https://ingest.example.com"
TEST_ACCESS = "D:P(A;;FA;;;OW)"
NOW = datetime(2026, 1, 10, 3, tzinfo=UTC)


def secret_forms(key: Ed25519PrivateKey) -> list[str]:
    raw = key.private_bytes_raw()
    return [raw.hex(), base64.b64encode(raw).decode(), repr(raw)]


# Signing


def test_signs_exactly_like_the_example_of_the_cloud() -> None:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(EXAMPLE["private_key_hex"]))
    identity = Identity(EXAMPLE["device"], ADDRESS, key)

    assert identity.public_key == EXAMPLE["public_key"]
    assert sign(identity, EXAMPLE["body"].encode(), NOW, EXAMPLE["nonce"]) == {
        "X-Device": EXAMPLE["device"],
        "X-Time": EXAMPLE["time"],
        "X-Nonce": EXAMPLE["nonce"],
        "X-Signature": EXAMPLE["signature"],
    }


def test_the_time_is_always_utc_with_milliseconds() -> None:
    lisbon_summer = datetime(2026, 7, 1, 4, 0, 0, 999_999, tzinfo=timezone(timedelta(hours=1)))
    assert sign(new_identity(ADDRESS), b"", lisbon_summer)["X-Time"] == "2026-07-01T03:00:00.999Z"


def test_each_request_has_its_own_nonce() -> None:
    identity = new_identity(ADDRESS)
    nonces = {sign(identity, b"", NOW)["X-Nonce"] for _ in range(50)}
    assert len(nonces) == 50
    assert {len(nonce) for nonce in nonces} == {22}


def test_every_identity_is_new_and_never_shows_its_key() -> None:
    first, second = new_identity(ADDRESS), new_identity(ADDRESS)
    assert first.device != second.device
    assert first.public_key != second.public_key
    assert not any(form in repr(first) for form in secret_forms(first.key))


@pytest.mark.parametrize(
    "address", [ADDRESS, "https://a.workers.dev:8443", "http://127.0.0.1:8787", "http://127.0.0.1"]
)
def test_accepts_the_address(address: str) -> None:
    assert is_address(address)


@pytest.mark.parametrize(
    "address",
    [
        "",
        "ingest.example.com",
        "http://ingest.example.com",
        "http://127.0.0.1.example.com",
        "http://127.0.0.1@example.com",
        "https://user:pass@example.com",
        "https://example.com/path",
        "https://example.com?x",
        "https://example.com#x",
        "https://example.com\n",
        "https://exam ple.com",
        "https://",
        "ftp://example.com",
    ],
)
def test_refuses_the_address(address: str) -> None:
    assert not is_address(address)


# Storing


def test_reads_back_what_it_stored_encrypted(tmp_path: Path) -> None:
    path = tmp_path / stored.FILE
    identity = new_identity(ADDRESS)
    stored.save_identity(path, identity, TEST_ACCESS)

    loaded = stored.load_identity(path)
    assert loaded is not None
    assert (loaded.device, loaded.address) == (identity.device, ADDRESS)
    assert loaded.public_key == identity.public_key
    content = path.read_bytes()
    assert identity.key.private_bytes_raw() not in content
    assert base64.b64encode(identity.key.private_bytes_raw()) not in content


def test_no_file_means_no_cloud(tmp_path: Path) -> None:
    assert stored.load_identity(tmp_path / stored.FILE) is None


@pytest.mark.parametrize(
    "text",
    [
        "{",
        "[]",
        "null",
        '["device"]',
        '["not-a-uuid", "https://example.com", "AAAA"]',
        '[1, "https://example.com", "AAAA"]',
        '["00000000-0000-4000-8000-000000000001", "https://example.com", "secret-short-key"]',
        '["00000000-0000-4000-8000-000000000001", "http://example.com", "AAAA"]',
        '["00000000-0000-4000-8000-000000000001", 5, "AAAA"]',
    ],
)
def test_a_damaged_file_is_an_error_without_its_content(tmp_path: Path, text: str) -> None:
    path = tmp_path / stored.FILE
    protected.save_secret(path, text, TEST_ACCESS)
    with pytest.raises(protected.CredentialsError) as caught:
        stored.load_identity(path)
    assert str(caught.value) == "cloud.bin is damaged or belongs to another account"


# Command


@pytest.fixture
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real permissions need an administrator."""
    save = stored.save_identity
    monkeypatch.setattr(
        stored, "save_identity", lambda path, identity: save(path, identity, TEST_ACCESS)
    )


def set_cloud(data: Path, *extra: str, address: str = ADDRESS) -> int:
    return main(["set-cloud", "--data", str(data), "--address", address, *extra])


@pytest.mark.usefixtures("writable")
def test_set_cloud_shows_only_what_is_public(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert set_cloud(tmp_path, address=f"{ADDRESS}/") == 0
    identity = stored.load_identity(tmp_path / stored.FILE)
    assert identity is not None
    assert identity.address == ADDRESS
    shown = capsys.readouterr()
    assert identity.device in shown.out
    assert identity.public_key in shown.out
    assert not any(form in shown.out + shown.err for form in secret_forms(identity.key))


@pytest.mark.usefixtures("writable")
def test_set_cloud_replaces_a_key_only_when_asked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / stored.FILE
    assert set_cloud(tmp_path) == 0
    before = path.read_bytes()
    assert set_cloud(tmp_path) == 1
    assert "--replace" in capsys.readouterr().err
    assert path.read_bytes() == before
    path.write_bytes(b"damaged")
    assert set_cloud(tmp_path) == 1
    assert set_cloud(tmp_path, "--replace") == 0
    assert stored.load_identity(path) is not None


def test_set_cloud_refuses_a_bad_address(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert set_cloud(tmp_path, address="http://example.com") == 1
    assert "https://" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_only_the_service_and_administrators_get_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    used: list[str] = []
    monkeypatch.setattr(stored, "save_secret", lambda path, text, access: used.append(access))
    assert set_cloud(tmp_path) == 0
    assert used == [f"O:BAD:P(A;;FA;;;BA)(A;;FR;;;{protected.SERVICE_SID})"]
