import ctypes
import sys
from ctypes import wintypes
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest

from escalene.collectors import windows_system
from escalene.collectors.windows_system import collect_system
from escalene.models import InstallerPolicy, InstallerPolicyObservation, LsaProtectionObservation, SystemInfo


POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\Installer"
MACHINE_POLICY_SOURCE = fr"HKLM\{POLICY_KEY}"
USER_POLICY_SOURCE = fr"HKCU\{POLICY_KEY}"
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
LSA_SOURCE = fr"HKLM\{LSA_KEY}"
ABSENT_LSA = LsaProtectionObservation("absent", LSA_SOURCE, diagnostic="Registry key is missing")
ABSENT_POLICY = InstallerPolicy(
    InstallerPolicyObservation("absent", MACHINE_POLICY_SOURCE, diagnostic="Registry key is missing"),
    InstallerPolicyObservation("absent", USER_POLICY_SOURCE, diagnostic="Registry key is missing"),
)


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

    def open_key(hive, path, reserved, access):
        if path in (POLICY_KEY, LSA_KEY):
            raise FileNotFoundError(path)
        return key

    winreg = SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(), HKEY_CURRENT_USER=object(), KEY_QUERY_VALUE=1, KEY_WOW64_64KEY=0x100,
        REG_SZ=1, REG_DWORD=4, OpenKey=Mock(side_effect=open_key),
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
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0, architecture, ABSENT_POLICY, ABSENT_LSA),)
    assert winreg.OpenKey.call_args_list == [
        call(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, 0x101),
        call(winreg.HKEY_LOCAL_MACHINE, POLICY_KEY, 0, 1),
        call(winreg.HKEY_CURRENT_USER, POLICY_KEY, 0, 1),
        call(winreg.HKEY_LOCAL_MACHINE, LSA_KEY, 0, 1),
    ]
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
    assert result.records == (SystemInfo("Professional", None, 19045, None, "x64", ABSENT_POLICY, ABSENT_LSA),)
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
    assert result.records == (SystemInfo("Professional", "24H2", 26100, None, "x64", ABSENT_POLICY, ABSENT_LSA),)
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
    assert result.records == (SystemInfo("Professional", "24H2", 26100, None, "x64", ABSENT_POLICY, ABSENT_LSA),)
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
    assert result.records == (SystemInfo("Professional", "24H2", 26100, None, "x64", ABSENT_POLICY, ABSENT_LSA),)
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

    record = SystemInfo("Professional", "24H2", 26100, 0, installer_policy=ABSENT_POLICY, lsa_protection=ABSENT_LSA)
    assert result.records == ((record,) if registry_available else ())
    assert result.status == ("partial" if registry_available else "unavailable")
    assert "Native architecture: IsWow64Process2 is unavailable" in result.errors
    if not registry_available:
        assert len(result.errors) == 5
        assert all("Access is denied" in error for error in result.errors[-3:])
        assert "Access is denied" in result.errors[0]
        key.__enter__.assert_not_called()
    win32api.OpenProcess.assert_not_called()
    handle.Close.assert_not_called()


def test_registry_key_denial_preserves_confirmed_architecture(registry, architecture_api):
    winreg, key, _, _ = registry
    winreg.OpenKey.side_effect = PermissionError("Access is denied")

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record.native_architecture == "x64"
    assert record.edition is None
    assert record.installer_policy.machine.state == "unavailable"
    assert record.installer_policy.current_user.state == "unavailable"
    assert "CurrentVersion" in result.errors[0] and "Access is denied" in result.errors[0]
    winreg.QueryValueEx.assert_not_called()
    key.__enter__.assert_not_called()


def test_process_open_failure_keeps_version_fields(registry, architecture_api):
    _, handle, win32api, is_wow64_process_2 = architecture_api
    win32api.OpenProcess.side_effect = WindowsError("Access is denied")

    result = collect_system()

    assert result.status == "partial"
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0, installer_policy=ABSENT_POLICY, lsa_protection=ABSENT_LSA),)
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
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0, installer_policy=ABSENT_POLICY, lsa_protection=ABSENT_LSA),)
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
    assert result.records == (SystemInfo("Professional", "24H2", 26100, 0, installer_policy=ABSENT_POLICY, lsa_protection=ABSENT_LSA),)
    assert result.errors == ("Native architecture: IsWow64Process2 failed (invocation failed)",)
    handle.Close.assert_called_once_with()



@pytest.fixture
def installer_registry(registry, dlls):
    winreg, _, _, _ = registry
    hives = (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER)
    policies = {}
    for handle_id, hive in enumerate(hives, start=24):
        key = MagicMock()
        key.__int__.return_value = handle_id
        policies[hive] = SimpleNamespace(
            key=key, open_error=None, status=0, kind=winreg.REG_DWORD, data=b"\x00" * 4,
        )

    open_version = winreg.OpenKey.side_effect

    def open_key(hive, path, reserved, access):
        if path != POLICY_KEY:
            return open_version(hive, path, reserved, access)
        reply = policies[hive]
        if reply.open_error is not None:
            raise reply.open_error
        return reply.key

    libraries, _ = dlls
    native_query = libraries["advapi32"].RegQueryValueExW
    query_version = native_query.side_effect
    replies_by_handle = {int(reply.key): reply for reply in policies.values()}

    def query_value(handle, name, reserved, kind, data, size):
        if name != "AlwaysInstallElevated":
            return query_version(handle, name, reserved, kind, data, size)
        assert reserved is None and len(data) == 4
        reply = replies_by_handle[handle]
        if isinstance(reply.status, OSError):
            raise reply.status
        kind = ctypes.cast(kind, ctypes.POINTER(wintypes.DWORD)).contents
        size = ctypes.cast(size, ctypes.POINTER(wintypes.DWORD)).contents
        assert size.value == 4
        kind.value = reply.kind
        size.value = len(reply.data)
        # Intentionally write bytes even on failures to catch accidental decoding.
        ctypes.memmove(data, reply.data, min(len(reply.data), len(data)))
        return reply.status or (234 if len(reply.data) > len(data) else 0)

    winreg.OpenKey.side_effect = open_key
    native_query.side_effect = query_value
    return policies[winreg.HKEY_LOCAL_MACHINE], policies[winreg.HKEY_CURRENT_USER]


def test_policy_collects_both_hives_with_query_only_access(registry, installer_registry, architecture_api):
    winreg, _, _, _ = registry
    machine, user = installer_registry
    machine.data = b"\x01\x00\x00\x00"

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    assert result.records[0].installer_policy == InstallerPolicy(
        InstallerPolicyObservation("enabled", MACHINE_POLICY_SOURCE, 4, 4, 1),
        InstallerPolicyObservation("disabled", USER_POLICY_SOURCE, 4, 4, 0),
    )
    assert winreg.OpenKey.call_args_list[1:3] == [
        call(winreg.HKEY_LOCAL_MACHINE, POLICY_KEY, 0, winreg.KEY_QUERY_VALUE),
        call(winreg.HKEY_CURRENT_USER, POLICY_KEY, 0, winreg.KEY_QUERY_VALUE),
    ]
    for reply in (machine, user):
        reply.key.__enter__.assert_called_once_with()
        reply.key.__exit__.assert_called_once_with(None, None, None)


def test_policy_distinguishes_a_missing_key_and_missing_value(installer_registry, architecture_api):
    machine, user = installer_registry
    machine.open_error = FileNotFoundError()
    user.status = 2

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    assert result.records[0].installer_policy == InstallerPolicy(
        ABSENT_POLICY.machine,
        InstallerPolicyObservation("absent", USER_POLICY_SOURCE, diagnostic="Registry value is missing"),
    )
    machine.key.__enter__.assert_not_called()
    user.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize(
    ("kind", "data", "value", "diagnostic"),
    [
        (4, b"\x02\x00\x00\x00", 2, "Unexpected REG_DWORD value"),
        (4, b"\xff" * 4, 0xFFFFFFFF, "Unexpected REG_DWORD value"),
        (1, b"1\x00\x00\x00", None, "Unexpected registry type"),
        (0, b"", None, "Unexpected registry type"),
        (4, b"", None, "Invalid REG_DWORD size"),
        (4, b"\x00" * 3, None, "Invalid REG_DWORD size"),
    ],
)
def test_policy_preserves_unexpected_evidence(installer_registry, architecture_api, kind, data, value, diagnostic):
    machine, _ = installer_registry
    machine.kind = kind
    machine.data = data

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    policy = result.records[0].installer_policy
    assert policy.machine.state == "unexpected"
    assert policy.machine.registry_type == kind
    assert policy.machine.byte_length == len(data)
    assert policy.machine.value == value
    assert policy.machine.diagnostic.startswith(diagnostic)
    assert policy.current_user.state == "disabled"
    machine.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize("kind", [4, 1])
def test_policy_more_data_uses_length_and_type_without_decoding_buffer(
    installer_registry, architecture_api, monkeypatch, kind,
):
    machine, _ = installer_registry
    poison = b"\x01\x00\x00\x00"
    machine.kind = kind
    machine.data = poison + b"overflow"

    class CheckedInt(int):
        @classmethod
        def from_bytes(cls, data, byteorder):
            assert bytes(data) != poison, "the ERROR_MORE_DATA buffer must never be decoded"
            return int.from_bytes(data, byteorder)

    monkeypatch.setattr(windows_system, "int", CheckedInt, raising=False)

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    observation = result.records[0].installer_policy.machine
    assert observation.state == "unexpected"
    assert observation.registry_type == kind
    assert observation.byte_length == len(machine.data)
    assert observation.value is None
    assert observation.diagnostic
    machine.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize("scope", [0, 1])
@pytest.mark.parametrize(
    ("field", "error", "diagnostic"),
    [
        ("open_error", PermissionError("Access is denied"), "Access is denied"),
        ("open_error", OSError("Cannot read key"), "Cannot read key"),
        ("status", 5, "Windows error 5"),
        ("status", 1018, "Windows error 1018"),
        ("status", OSError("Invocation failed"), "Invocation failed"),
    ],
)
def test_policy_failure_preserves_sibling_and_os(
    installer_registry, architecture_api, scope, field, error, diagnostic,
):
    reply = installer_registry[scope]
    setattr(reply, field, error)

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record.edition == "Professional" and record.native_architecture == "x64"
    observations = (record.installer_policy.machine, record.installer_policy.current_user)
    unavailable = observations[scope]
    assert unavailable.state == "unavailable"
    assert unavailable.registry_type is None and unavailable.byte_length is None and unavailable.value is None
    assert diagnostic in unavailable.diagnostic
    assert observations[1 - scope].state == "disabled"
    inventory_error, = result.errors
    assert unavailable.source in inventory_error and diagnostic in inventory_error
    if field == "open_error":
        reply.key.__enter__.assert_not_called()
    else:
        reply.key.__exit__.assert_called_once()


def test_confirmed_policy_absence_preserves_a_record_when_os_fields_are_unavailable(
    registry, installer_registry, architecture_api, dlls,
):
    winreg, _, _, _ = registry
    machine, user = installer_registry
    machine.open_error = FileNotFoundError()
    user.status = 5
    open_policy = winreg.OpenKey.side_effect

    def open_key(hive, path, reserved, access):
        if path != POLICY_KEY:
            raise PermissionError("Access is denied")
        return open_policy(hive, path, reserved, access)

    winreg.OpenKey.side_effect = open_key
    libraries, _ = dlls
    del libraries["kernel32"].IsWow64Process2

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record.edition is None and record.native_architecture is None
    assert record.installer_policy.machine.state == "absent"
    assert record.installer_policy.current_user.state == "unavailable"


def test_missing_registry_module_preserves_architecture(registry, architecture_api, monkeypatch):
    monkeypatch.setitem(sys.modules, "winreg", None)

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record.native_architecture == "x64"
    assert record.installer_policy.machine.state == "unavailable"
    assert record.installer_policy.current_user.state == "unavailable"
    assert record.lsa_protection == LsaProtectionObservation(
        "unavailable", LSA_SOURCE, diagnostic="The Windows registry API is unavailable",
    )
    assert len(result.errors) == 4
    assert result.errors[-1] == f"RunAsPPL ({LSA_SOURCE}): The Windows registry API is unavailable"


def test_missing_registry_query_entry_point_closes_policy_keys(
    installer_registry, lsa_registry, architecture_api, dlls,
):
    libraries, _ = dlls
    del libraries["advapi32"].RegQueryValueExW

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record.edition == "Professional"
    assert record.installer_policy.machine.state == "unavailable"
    assert record.installer_policy.current_user.state == "unavailable"
    assert all("RegQueryValueExW is unavailable" in error for error in result.errors)
    assert record.lsa_protection == LsaProtectionObservation(
        "unavailable", LSA_SOURCE, diagnostic="RegQueryValueExW is unavailable",
    )
    assert result.errors[-1] == f"RunAsPPL ({LSA_SOURCE}): RegQueryValueExW is unavailable"
    for reply in (*installer_registry, lsa_registry):
        reply.key.__exit__.assert_called_once()


@pytest.fixture
def lsa_registry(registry, dlls):
    winreg, _, _, _ = registry
    key = MagicMock()
    key.__int__.return_value = 26
    reply = SimpleNamespace(key=key, open_error=None, status=0, kind=winreg.REG_DWORD, data=b"\x00" * 4)

    open_registry_key = winreg.OpenKey.side_effect

    def open_key(hive, path, reserved, access):
        if path != LSA_KEY:
            return open_registry_key(hive, path, reserved, access)
        assert hive is winreg.HKEY_LOCAL_MACHINE and reserved == 0 and access == winreg.KEY_QUERY_VALUE
        if reply.open_error is not None:
            raise reply.open_error
        return key

    libraries, _ = dlls
    native_query = libraries["advapi32"].RegQueryValueExW
    query_registry_value = native_query.side_effect

    def query_value(handle, name, reserved, kind, data, size):
        if handle != int(key):
            return query_registry_value(handle, name, reserved, kind, data, size)
        assert name == "RunAsPPL" and reserved is None and len(data) == 4
        if isinstance(reply.status, OSError):
            raise reply.status
        registry_type = ctypes.cast(kind, ctypes.POINTER(wintypes.DWORD)).contents
        byte_length = ctypes.cast(size, ctypes.POINTER(wintypes.DWORD)).contents
        assert byte_length.value == 4
        registry_type.value = reply.kind
        byte_length.value = len(reply.data)
        # Set bytes even on error to catch accidental decoding.
        ctypes.memmove(data, reply.data, min(len(reply.data), len(data)))
        return reply.status or (234 if len(reply.data) > len(data) else 0)

    winreg.OpenKey.side_effect = open_key
    native_query.side_effect = query_value
    return reply


@pytest.mark.parametrize(
    ("value", "expected_state"),
    [(0, "explicit_zero"), (1, "configured_with_uefi_lock"), (2, "configured_without_uefi_lock")],
)
def test_run_as_ppl_collects_configuration_with_query_only_access(lsa_registry, architecture_api, value, expected_state):
    lsa_registry.data = value.to_bytes(4, "little")

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    assert result.records[0].lsa_protection == LsaProtectionObservation(expected_state, LSA_SOURCE, 4, 4, value)
    lsa_registry.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize("key_missing", [True, False])
def test_run_as_ppl_distinguishes_missing_key_and_value(lsa_registry, architecture_api, key_missing):
    if key_missing:
        lsa_registry.open_error = FileNotFoundError()
    else:
        lsa_registry.status = 2

    result = collect_system()

    assert result.status == "collected"
    assert result.records[0].lsa_protection == (
        ABSENT_LSA if key_missing else LsaProtectionObservation("absent", LSA_SOURCE, diagnostic="Registry value is missing")
    )
    if key_missing:
        lsa_registry.key.__enter__.assert_not_called()
    else:
        lsa_registry.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize(
    ("kind", "data", "value", "diagnostic"),
    [
        (4, b"\xff" * 4, 0xFFFFFFFF, "Unexpected REG_DWORD value (expected 0, 1 or 2)"),
        (1, b"x\x00\x00\x00", None, "Unexpected registry type (expected REG_DWORD)"),
        (4, b"", None, "Invalid REG_DWORD size (expected 4 bytes)"),
        (4, b"\x00" * 3, None, "Invalid REG_DWORD size (expected 4 bytes)"),
    ],
)
def test_run_as_ppl_preserves_evidence_for_unexpected_configuration(lsa_registry, architecture_api, kind, data, value, diagnostic):
    lsa_registry.kind = kind
    lsa_registry.data = data

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    assert result.records[0].lsa_protection == LsaProtectionObservation(
        "unexpected", LSA_SOURCE, kind, len(data), value, diagnostic,
    )
    lsa_registry.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize(
    ("kind", "diagnostic"),
    [(4, "Invalid REG_DWORD size (expected 4 bytes)"), (3, "Unexpected registry type (expected REG_DWORD)")],
)
def test_run_as_ppl_more_data_keeps_metadata_without_decoding_payload(
    lsa_registry, architecture_api, monkeypatch, kind, diagnostic,
):
    poison = b"\x02\x00\x00\x00"
    lsa_registry.kind = kind
    lsa_registry.data = poison + b"overflow"

    class CheckedInt(int):
        @classmethod
        def from_bytes(cls, data, byteorder):
            assert bytes(data) != poison, "the ERROR_MORE_DATA buffer must never be decoded"
            return int.from_bytes(data, byteorder)

    monkeypatch.setattr(windows_system, "int", CheckedInt, raising=False)

    result = collect_system()

    assert result.status == "collected"
    assert result.errors == ()
    assert result.records[0].lsa_protection == LsaProtectionObservation(
        "unexpected", LSA_SOURCE, kind, len(lsa_registry.data), diagnostic=diagnostic,
    )
    lsa_registry.key.__exit__.assert_called_once_with(None, None, None)


@pytest.mark.parametrize(
    ("field", "failure", "diagnostic"),
    [
        ("open_error", PermissionError("Access denied"), "Cannot open registry key (Access denied)"),
        ("status", 5, "RegQueryValueExW failed (Windows error 5)"),
        ("status", 1018, "RegQueryValueExW failed (Windows error 1018)"),
        ("status", OSError("Invocation failed"), "Cannot query registry value (Invocation failed)"),
    ],
)
def test_run_as_ppl_query_failure_preserves_os_and_installer(
    installer_registry, lsa_registry, architecture_api, field, failure, diagnostic,
):
    machine, _ = installer_registry
    machine.data = b"\x01\x00\x00\x00"
    setattr(lsa_registry, field, failure)

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record == SystemInfo(
        "Professional", "24H2", 26100, 0, "x64",
        InstallerPolicy(
            InstallerPolicyObservation("enabled", MACHINE_POLICY_SOURCE, 4, 4, 1),
            InstallerPolicyObservation("disabled", USER_POLICY_SOURCE, 4, 4, 0),
        ),
        LsaProtectionObservation("unavailable", LSA_SOURCE, diagnostic=diagnostic),
    )
    assert result.errors == (f"RunAsPPL ({LSA_SOURCE}): {diagnostic}",)
    if field == "open_error":
        lsa_registry.key.__enter__.assert_not_called()
    else:
        lsa_registry.key.__exit__.assert_called_once()


@pytest.mark.parametrize(
    ("data", "status", "expected_state"),
    [(b"\x00" * 4, 2, "absent"), (b"\x02\x00\x00\x00", 0, "configured_without_uefi_lock"), (b"", 0, "unexpected")],
)
def test_run_as_ppl_observation_preserves_record_when_other_sources_fail(
    registry, lsa_registry, architecture_api, dlls, data, status, expected_state,
):
    winreg, _, _, _ = registry
    open_lsa = winreg.OpenKey.side_effect

    def open_key(hive, path, reserved, access):
        if path != LSA_KEY:
            raise PermissionError("Access denied")
        return open_lsa(hive, path, reserved, access)

    winreg.OpenKey.side_effect = open_key
    libraries, _ = dlls
    del libraries["kernel32"].IsWow64Process2
    lsa_registry.data = data
    lsa_registry.status = status

    result = collect_system()

    assert result.status == "partial"
    record, = result.records
    assert record.lsa_protection.state == expected_state
    assert record.edition is None and record.native_architecture is None
    assert record.installer_policy.machine.state == "unavailable"
    assert record.installer_policy.current_user.state == "unavailable"
    assert len(result.errors) == 4
