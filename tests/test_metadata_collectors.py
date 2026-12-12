import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest

from escalene.collectors.windows_tasks import collect_tasks
from escalene.collectors.windows_startup import RUN_KEYS, collect_startup
from escalene.models import ScheduledTask, StartupEntry


class ComError(Exception):
    def __init__(self, hresult, message):
        super().__init__(message)
        self.hresult = hresult


def folder(path, tasks=(), children=()):
    def collection(items):
        return SimpleNamespace(Count=len(items), Item=Mock(side_effect=items))

    return SimpleNamespace(
        Path=path, GetTasks=Mock(return_value=collection(tasks)),
        GetFolders=Mock(return_value=collection(children)),
    )


@pytest.fixture
def scheduler(monkeypatch):
    apartment = SimpleNamespace(CoInitializeEx=Mock(), COINIT_APARTMENTTHREADED=2,
                                CoUninitialize=Mock(), com_error=ComError)
    dispatch = Mock()
    monkeypatch.setitem(sys.modules, "pythoncom", apartment)
    monkeypatch.setitem(sys.modules, "winerror", SimpleNamespace(RPC_E_CHANGED_MODE=-2147417850))
    monkeypatch.setitem(sys.modules, "win32com.client.dynamic", SimpleNamespace(Dispatch=dispatch))
    return dispatch, apartment


def test_nested_tasks_and_denied_siblings(scheduler):
    dispatch, apartment = scheduler
    denied = ComError(5, "access denied")
    task = SimpleNamespace(Path=r"\Dept\Daily", State=3, Enabled=True)
    child = folder(r"\Dept", (denied, task))
    child.GetFolders.side_effect = denied
    root = folder("\\", children=(child, denied))
    dispatch.return_value.GetFolder.return_value = root
    result = collect_tasks()
    dispatch.assert_called_once_with("Schedule.Service")
    dispatch.return_value.Connect.assert_called_once_with()
    dispatch.return_value.GetFolder.assert_called_once_with("\\")
    for entry in (root, child):
        entry.GetTasks.assert_called_once_with(1)
        entry.GetFolders.assert_called_once_with(0)
    assert child.GetTasks.return_value.Item.call_args_list == [call(1), call(2)]
    assert result.records == (ScheduledTask(task.Path, "ready", True),)
    assert result.status == "partial"
    assert len(result.errors) == 3 and all("access denied" in message for message in result.errors)
    apartment.CoUninitialize.assert_called_once_with()


@pytest.mark.parametrize("failure", ["connect", "folder", "initialized", "changed_mode", None])
def test_scheduler_availability_and_apartment_cleanup(scheduler, failure):
    dispatch, apartment = scheduler
    root = folder("\\")
    dispatch.return_value.GetFolder.return_value = root
    denied = ComError(5, "access denied")
    if failure == "connect":
        dispatch.return_value.Connect.side_effect = denied
    elif failure == "folder":
        root.GetTasks.side_effect = denied
    elif failure == "initialized":
        apartment.CoInitializeEx.side_effect = denied
    elif failure == "changed_mode":
        apartment.CoInitializeEx.side_effect = ComError(-2147417850, "different apartment")
    result = collect_tasks()
    assert not result.records
    assert result.status == ("collected" if failure in (None, "changed_mode") else "unavailable")
    assert bool(result.errors) == (result.status == "unavailable")
    apartment.CoInitializeEx.assert_called_once_with(2)
    assert apartment.CoUninitialize.call_count == int(failure not in ("changed_mode", "initialized"))


def win_error(code):
    error = OSError(f"Windows error {code}")
    error.winerror = code
    return error


@pytest.fixture
def registry(monkeypatch):
    api = SimpleNamespace(HKEY_CURRENT_USER=1, HKEY_LOCAL_MACHINE=2, KEY_QUERY_VALUE=1,
                          KEY_WOW64_64KEY=256, KEY_WOW64_32KEY=512, REG_SZ=1, REG_EXPAND_SZ=2,
                          OpenKey=Mock(), EnumValue=Mock())
    monkeypatch.setitem(sys.modules, "winreg", api)
    monkeypatch.setattr("platform.machine", lambda: "AMD64")
    return api


def test_registry_reads_distinct_views_and_closes_keys_on_error(registry):
    api = registry
    hkcu, hklm64, hklm32 = (MagicMock() for _ in range(3))
    api.OpenKey.side_effect = [hkcu, FileNotFoundError(), hklm64, PermissionError("denied"),
                               hklm32, FileNotFoundError()]
    api.EnumValue.side_effect = [
        ("User App", r"%APPDATA%\App.exe", api.REG_EXPAND_SZ), win_error(259),
        ("App", "native", api.REG_SZ), win_error(5),
        ("App", "other", api.REG_SZ), win_error(259),
    ]
    result = collect_startup()
    assert api.OpenKey.call_args_list == [
        call(hive, path, 0, view | api.KEY_QUERY_VALUE)
        for hive, view in ((1, 0), (2, 256), (2, 512)) for path in RUN_KEYS
    ]
    assert result.records == (
        StartupEntry("HKCU", RUN_KEYS[0], "shared", "User App", r"%APPDATA%\App.exe", "REG_EXPAND_SZ"),
        StartupEntry("HKLM", RUN_KEYS[0], "64-bit", "App", "native", "REG_SZ"),
        StartupEntry("HKLM", RUN_KEYS[0], "32-bit", "App", "other", "REG_SZ"),
    )
    assert result.status == "partial"
    assert len(result.errors) == 2
    assert all("HKLM" in error and "64-bit" in error for error in result.errors)
    for key in (hkcu, hklm64, hklm32):
        key.__exit__.assert_called_once()


@pytest.mark.parametrize("denied", [False, True])
def test_native_32_bit_registry_missing_vs_denied(registry, monkeypatch, denied):
    monkeypatch.setattr("platform.machine", lambda: "x86")
    registry.OpenKey.side_effect = PermissionError("denied") if denied else FileNotFoundError()
    result = collect_startup()
    assert result.status == ("unavailable" if denied else "collected")
    assert len(result.errors) == (4 if denied else 0)
    assert not result.records
    assert registry.OpenKey.call_args_list == [
        call(hive, path, 0, registry.KEY_QUERY_VALUE) for hive in (1, 2) for path in RUN_KEYS
    ]
