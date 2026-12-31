import logging
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from threading import Event

import pytest

from acessometro_agent.logs import LOG_FILE, describe, log_to_file

if sys.platform != "win32":
    pytest.skip("needs Windows", allow_module_level=True)

import servicemanager
import win32security
import win32service

from acessometro_agent import runner, service
from acessometro_agent.notifiers import credentials
from acessometro_agent.notifiers.telegram import Credentials
from acessometro_agent.power import Power, State

# The same as in real use, but owned by whoever runs the tests.
TEST_ACCESS = f"D:P(A;;FA;;;OW)(A;;FR;;;{credentials.SERVICE_SID})"
TOKEN = "123456789:" + "FAKE-token_" * 3 + "xx"


@pytest.fixture(autouse=True)
def restore_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    for handler in root.handlers:
        if handler not in handlers:
            handler.close()
    root.handlers, root.level = handlers, level


# Running and stopping


def test_stops_soon_after_windows_asks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / service.SERVICE_NAME
    folder.mkdir()
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    running = Event()

    def serve(data: Path, stop: Event, power: Power | None) -> None:
        assert data == folder
        running.set()
        assert stop.wait(10)

    monkeypatch.setattr(service, "serve", serve)
    servicemanager.Debugging(True)
    servicemanager.PrepareToHostSingle(service.AgentService)
    agent = service.AgentService([service.SERVICE_NAME])
    thread = threading.Thread(target=agent.SvcRun, daemon=True)
    thread.start()
    assert running.wait(5)
    agent.SvcStop()
    thread.join(5)

    assert not thread.is_alive()
    log = (folder / LOG_FILE).read_text(encoding="utf-8")
    assert "INFO started" in log
    assert "INFO stopped" in log


def failing(message: str) -> Callable[[Path, Event, Power | None], None]:
    def serve(data: Path, stop: Event, power: Power | None) -> None:
        raise ValueError(message)

    return serve


def test_a_failure_is_logged_without_its_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "serve", failing("private@example.com"))

    assert service.run_service(tmp_path, Event()) is False
    log = (tmp_path / LOG_FILE).read_text(encoding="utf-8")
    assert "CRITICAL failed: ValueError at service.py:" in log
    assert "test_service.py:" in log
    assert "private" not in log


def test_a_failure_ends_the_process_so_that_windows_restarts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    codes: list[int] = []
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    monkeypatch.setattr("os._exit", codes.append)
    servicemanager.Debugging(True)
    service.AgentService([service.SERVICE_NAME]).SvcDoRun()

    # The folder is missing. The service must not create it with open permissions.
    assert codes == [1]
    assert list(tmp_path.iterdir()) == []


def test_windows_tells_the_service_that_it_suspends() -> None:
    servicemanager.Debugging(True)
    agent = service.AgentService([service.SERVICE_NAME])
    told: list[State] = []
    agent._power.announce = lambda: told.append(agent._power.state)
    accepted = agent.GetAcceptedControls()
    for control in ("STOP", "SHUTDOWN", "PRESHUTDOWN", "POWEREVENT"):
        assert accepted & getattr(win32service, f"SERVICE_ACCEPT_{control}")

    agent.SvcOtherEx(win32service.SERVICE_CONTROL_POWEREVENT, 10, None)  # battery
    agent.SvcOtherEx(win32service.SERVICE_CONTROL_PARAMCHANGE, 4, None)
    assert told == []
    agent.SvcOtherEx(win32service.SERVICE_CONTROL_POWEREVENT, 4, None)
    assert told == [State.SHUTDOWN]
    assert not agent._stop.is_set()
    agent.SvcOtherEx(win32service.SERVICE_CONTROL_POWEREVENT, 18, None)
    assert agent._power.state is State.AWAKE


@pytest.mark.parametrize("early", [True, False])
def test_a_shutdown_is_announced_before_the_loop_stops(early: bool) -> None:
    servicemanager.Debugging(True)
    agent = service.AgentService([service.SERVICE_NAME])
    told: list[tuple[State, bool]] = []
    agent._power.announce = lambda: told.append((agent._power.state, agent._stop.is_set()))
    if early:
        agent.SvcOtherEx(win32service.SERVICE_CONTROL_PRESHUTDOWN, 0, None)
    else:
        agent.SvcShutdown()
    assert told == [(State.SHUTDOWN, False)]
    assert agent._stop.is_set()


def test_stopping_only_the_service_announces_nothing() -> None:
    servicemanager.Debugging(True)
    agent = service.AgentService([service.SERVICE_NAME])
    told: list[State] = []
    agent._power.announce = lambda: told.append(agent._power.state)
    agent.SvcStop()
    assert told == []
    assert agent._power.state is State.AWAKE


def test_started_by_hand_explains_what_to_do(capsys: pytest.CaptureFixture[str]) -> None:
    servicemanager.Debugging(False)
    assert service.main() == 1
    assert "acessometro-agent run" in capsys.readouterr().err


# Log file


def test_the_log_has_a_limited_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("acessometro_agent.logs._MAX_BYTES", 2000)
    log_to_file(tmp_path)
    for number in range(500):
        logging.getLogger("test").info("line %d", number)

    files = list(tmp_path.iterdir())
    assert len(files) == 4
    assert all(file.stat().st_size <= 2000 for file in files)
    assert "line 499" in (tmp_path / LOG_FILE).read_text(encoding="utf-8")


def test_describe_an_error_that_was_not_raised() -> None:
    assert describe(ValueError("private")) == "ValueError at "


# Permissions of the token


def test_only_the_service_and_administrators_get_access() -> None:
    owner, access = credentials.ACCESS.split("D:")
    assert owner == "O:BA"
    assert access == f"P(A;;FA;;;BA)(A;;FR;;;{credentials.SERVICE_SID})"


def test_the_token_file_ignores_the_permissions_of_its_folder(tmp_path: Path) -> None:
    path = tmp_path / "telegram.bin"
    # Left behind by a failure, or put there by someone to keep their own access.
    path.with_suffix(".tmp").write_bytes(b"old")
    credentials.save(path, Credentials(TOKEN, 42), TEST_ACCESS)

    descriptor = win32security.GetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION)
    text = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        descriptor, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION
    )
    assert text == TEST_ACCESS
    assert not path.with_suffix(".tmp").exists()


def test_a_token_that_this_account_may_not_read(tmp_path: Path) -> None:
    path = tmp_path / "telegram.bin"
    credentials.save(path, Credentials(TOKEN, 42), TEST_ACCESS)
    only_delete = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        "D:P(A;;SDRCWD;;;OW)", win32security.SDDL_REVISION_1
    )
    win32security.SetFileSecurity(str(path), win32security.DACL_SECURITY_INFORMATION, only_delete)

    with pytest.raises(credentials.CredentialsError, match="administrator"):
        credentials.load(path)


def test_without_administrator_the_old_token_is_kept(tmp_path: Path) -> None:
    path = tmp_path / "telegram.bin"
    credentials.save(path, Credentials(TOKEN, 42), TEST_ACCESS)

    # Windows refuses this owner to everybody, administrators included.
    with pytest.raises(credentials.CredentialsError, match="only an administrator"):
        credentials.save(path, Credentials(TOKEN, 43), "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;OW)")
    assert credentials.load(path) == Credentials(TOKEN, 42)


def test_detection_goes_on_without_a_readable_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    senders: list[object] = []
    monkeypatch.setattr(runner, "run", lambda *arguments: senders.append(arguments[4]))

    runner.serve(tmp_path, Event())
    (tmp_path / "telegram.bin").write_bytes(b"damaged")
    runner.serve(tmp_path, Event())
    credentials.save(tmp_path / "telegram.bin", Credentials(TOKEN, 42), TEST_ACCESS)
    runner.serve(tmp_path, Event())

    assert [sender is None for sender in senders] == [True, True, False]
    assert "set-telegram" in caplog.text
    assert "telegram.bin is damaged" in caplog.text
    assert TOKEN not in caplog.text
