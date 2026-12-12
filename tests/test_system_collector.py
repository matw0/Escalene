import ctypes
import sys
from ctypes import wintypes
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest

from escalene.collectors.windows_system import collect_system
from escalene.models import SystemInfo


@pytest.fixture
def dlls(monkeypatch):
    libraries = {"advapi32": SimpleNamespace(), "kernel32": SimpleNamespace()}
    loader = Mock(side_effect=lambda name, **_: libraries[name])
    monkeypatch.setattr(ctypes, "WinDLL", loader, raising=False)
    return libraries, loader


@pytest.fixture
def registry(monkeypatch, dlls):
    key = MagicMock()
    key.__int__.return_value = 23
    values = {
        "EditionID": ("Professional", 1),
        "DisplayVersion": ("24H2", 1),
        "CurrentBuildNumber": ("26100", 1),
    }
    revision = SimpleNamespace(data=b"\x00" * 4, kind=4, status=0)

    def query_value(open_key, name):
        assert open_key is key
        value = values.get(name, FileNotFoundError(name))
        if isinstance(value, OSError):
            raise value
        return value

    def query_revision(handle, name, reserved, kind, data, size):
        assert handle == 23 and name == "UBR" and reserved is None
        kind = ctypes.cast(kind, ctypes.POINTER(wintypes.DWORD)).contents
        size = ctypes.cast(size, ctypes.POINTER(wintypes.DWORD)).contents
        assert size.value == 4 and len(data) == 4
        if revision.status:
            return revision.status
        kind.value = revision.kind
        size.value = len(revision.data)
        if size.value > len(data):
            return 234
        ctypes.memmove(data, revision.data, size.value)
        return 0

    winreg = SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(), KEY_QUERY_VALUE=1, KEY_WOW64_64KEY=0x100,
        REG_SZ=1, REG_DWORD=4, OpenKey=Mock(return_value=key),
        QueryValueEx=Mock(side_effect=query_value),
    )
    monkeypatch.setitem(sys.modules, "winreg", winreg)
    libraries, _ = dlls
    libraries["advapi32"].RegQueryValueExW = Mock(side_effect=query_revision)
    return winreg, key, values, revision


class WindowsError(Exception):
    pass


@pytest.fixture
def architecture_api(monkeypatch, dlls):
    machine = SimpleNamespace(process=0, native=0x8664)
    handle = MagicMock()
    handle.__int__.return_value = 82
    win32api = SimpleNamespace(
        GetCurrentProcessId=Mock(return_value=37),
        OpenProcess=Mock(return_value=handle),
    )

    def read_machines(process, process_machine, native_machine):
        assert process == 82
        ctypes.cast(process_machine, ctypes.POINTER(wintypes.USHORT)).contents.value = machine.process
        ctypes.cast(native_machine, ctypes.POINTER(wintypes.USHORT)).contents.value = machine.native
        return True

    is_wow64_process_2 = Mock(side_effect=read_machines)
    libraries, _ = dlls
    libraries["kernel32"].IsWow64Process2 = is_wow64_process_2
    monkeypatch.setitem(sys.modules, "win32api", win32api)
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=WindowsError))
    monkeypatch.setattr(ctypes, "get_last_error", Mock(return_value=5), raising=False)
    return machine, handle, win32api, is_wow64_process_2


@pytest.mark.parametrize(
    ("process", "native", "architecture"),
    [(0, 0x014C, "x86"), (0x014C, 0x8664, "x64"), (0x8664, 0xAA64, "ARM64")],
)
def test_system_uses_native_registry_view_and_machine(
    registry, architecture_api, dlls, process, native, architecture,
):
    winreg, key, _, _ = registry
    machine, handle, win32api, is_wow64_process_2 = architecture_api
    libraries, loader = dlls
    machine.process = process
    machine.native = native

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0, architecture),)
    winreg.OpenKey.assert_called_once_with(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, 0x101,
    )
    assert winreg.QueryValueEx.call_args_list == [
        call(key, "EditionID"), call(key, "DisplayVersion"),
        call(key, "CurrentBuildNumber"),
    ]
    query_revision = libraries["advapi32"].RegQueryValueExW
    query_revision.assert_called_once()
    dword_pointer = ctypes.POINTER(wintypes.DWORD)
    assert query_revision.argtypes == (
        wintypes.HKEY, wintypes.LPCWSTR, dword_pointer, dword_pointer,
        ctypes.POINTER(wintypes.BYTE), dword_pointer,
    )
    assert query_revision.restype is wintypes.LONG
    key.__enter__.assert_called_once_with()
    key.__exit__.assert_called_once_with(None, None, None)
    assert loader.call_args_list == [call("advapi32"), call("kernel32", use_last_error=True)]
    win32api.OpenProcess.assert_called_once_with(0x1000, False, 37)
    assert is_wow64_process_2.argtypes == (
        wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT),
    )
    assert is_wow64_process_2.restype is wintypes.BOOL
    handle.Close.assert_called_once_with()


def test_missing_version_and_denied_revision_preserve_other_values(registry, architecture_api):
    winreg, key, values, revision = registry
    del values["DisplayVersion"]
    del values["CurrentBuildNumber"]
    values["CurrentBuild"] = ("19045", winreg.REG_SZ)
    values["ReleaseId"] = ("2009", winreg.REG_SZ)
    revision.status = 5

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", None, 19045, None, "x64"),)
    assert result.errors == (
        "DisplayVersion: registry value is missing",
        "UBR: RegQueryValueExW failed (Windows error 5)",
    )
    assert call(key, "CurrentBuild") in winreg.QueryValueEx.call_args_list
    assert call(key, "ReleaseId") not in winreg.QueryValueEx.call_args_list
    key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize(
    ("value_name", "data", "field", "diagnostic"),
    [
        ("EditionID", (10, 4), "edition", "unexpected registry type"),
        ("EditionID", ("", 1), "edition", "invalid registry value"),
        ("DisplayVersion", ("24H2\r\n", 1), "display_version", "invalid registry value"),
        ("CurrentBuildNumber", ("26.100", 1), "build_number", "invalid registry value"),
        ("CurrentBuildNumber", ("9999999999", 1), "build_number", "invalid registry value"),
        ("CurrentBuildNumber", PermissionError("Access is denied"), "build_number", "Access is denied"),
    ],
)
def test_invalid_registry_field_does_not_hide_siblings(
    registry, architecture_api, value_name, data, field, diagnostic,
):
    winreg, key, values, _ = registry
    values[value_name] = data
    values["CurrentBuild"] = ("19045", winreg.REG_SZ)

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert getattr(record, field) is None
    assert record.native_architecture == "x64"
    assert len(result.errors) == 1
    assert result.errors[0].startswith(f"{value_name}: ") and diagnostic in result.errors[0]
    assert call(key, "CurrentBuild") not in winreg.QueryValueEx.call_args_list
    key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize("size", [0, 1, 2, 3, 5, 8])
def test_invalid_dword_size_does_not_look_like_confirmed_ubr_zero(registry, architecture_api, size):
    _, key, _, revision = registry
    revision.data = b"\x00" * size

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, None, "x64"),)
    assert result.errors == (f"UBR: invalid REG_DWORD size {size} bytes (expected 4)",)
    key.__exit__.assert_called_once_with(None, None, None)


def test_dword_ubr_decodes_unsigned_little_endian(registry, architecture_api):
    _, _, _, revision = registry
    revision.data = b"\x78\x56\x34\xF2"

    result = collect_system()

    assert result.status == "collected"
    assert result.records[0].update_build_revision == 0xF2345678


@pytest.mark.parametrize("size", [4, 8])
def test_wrong_ubr_type_remains_unavailable(registry, architecture_api, size):
    _, _, _, revision = registry
    revision.kind = 1
    revision.data = b"\x00" * size

    result = collect_system()

    assert result.status == "partial"
    assert result.records[0].update_build_revision is None
    assert result.errors == ("UBR: unexpected registry type 1 (expected 4)",)


def test_missing_ubr_is_reported_independently(registry, architecture_api):
    _, _, _, revision = registry
    revision.status = 2

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, None, "x64"),)
    assert result.errors == ("UBR: registry value is missing",)


@pytest.mark.parametrize("entry_point_exists", [True, False])
def test_ubr_api_problem_preserves_other_fields_and_closes_key(
    registry, architecture_api, dlls, entry_point_exists,
):
    _, key, _, _ = registry
    libraries, _ = dlls
    advapi32 = libraries["advapi32"]
    if entry_point_exists:
        advapi32.RegQueryValueExW.side_effect = OSError("invocation failed")
    else:
        del advapi32.RegQueryValueExW

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, None, "x64"),)
    assert result.errors == (
        "UBR: RegQueryValueExW failed (invocation failed)"
        if entry_point_exists else "UBR: RegQueryValueExW is unavailable",
    )
    key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize("registry_available", [False, True])
def test_missing_native_api_makes_only_architecture_unavailable(
    registry, architecture_api, dlls, registry_available,
):
    winreg, key, _, _ = registry
    _, handle, win32api, _ = architecture_api
    if not registry_available:
        winreg.OpenKey.side_effect = PermissionError("Access is denied")
    libraries, _ = dlls
    del libraries["kernel32"].IsWow64Process2

    result = collect_system()

    assert result.records == ((SystemInfo("Professional", "24H2", 26100, 0),) if registry_available else ())
    assert result.status == ("partial" if registry_available else "unavailable")
    assert result.errors[-1] == "Native architecture: IsWow64Process2 is unavailable"
    if not registry_available:
        assert "Access is denied" in result.errors[0]
        key.__enter__.assert_not_called()
    win32api.OpenProcess.assert_not_called()
    handle.Close.assert_not_called()


def test_registry_key_denial_preserves_confirmed_architecture(registry, architecture_api):
    winreg, key, _, _ = registry
    winreg.OpenKey.side_effect = PermissionError("Access is denied")

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo(native_architecture="x64"),)
    assert "CurrentVersion" in result.errors[0] and "Access is denied" in result.errors[0]
    winreg.QueryValueEx.assert_not_called()
    key.__enter__.assert_not_called()


def test_process_open_failure_keeps_version_fields(registry, architecture_api):
    _, handle, win32api, is_wow64_process_2 = architecture_api
    win32api.OpenProcess.side_effect = WindowsError("Access is denied")

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0),)
    assert result.errors == ("Native architecture: OpenProcess failed (Access is denied)",)
    is_wow64_process_2.assert_not_called()
    handle.Close.assert_not_called()


@pytest.mark.parametrize("api_fails", [True, False])
def test_failed_or_unrecognized_native_result_closes_handle(registry, architecture_api, api_fails):
    machine, handle, _, is_wow64_process_2 = architecture_api
    machine.process = 0x8664
    machine.native = 0
    if api_fails:
        is_wow64_process_2.side_effect = None
        is_wow64_process_2.return_value = False

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0),)
    assert result.errors == (
        "Native architecture: IsWow64Process2 failed (Windows error 5)"
        if api_fails else "Native architecture: unrecognized machine code 0x0000",
    )
    handle.Close.assert_called_once_with()


def test_architecture_invocation_error_preserves_version_and_closes_handle(registry, architecture_api):
    _, handle, _, is_wow64_process_2 = architecture_api
    is_wow64_process_2.side_effect = OSError("invocation failed")

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0),)
    assert result.errors == ("Native architecture: IsWow64Process2 failed (invocation failed)",)
    handle.Close.assert_called_once_with()
