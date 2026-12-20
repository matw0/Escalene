import json
import runpy
import sys
from argparse import Namespace
from types import ModuleType
from unittest.mock import Mock

import pytest

from escalene import models


PROCESS_ERROR = "Run as account lookup: 5 | Access is denied."
HIDDEN_PROCESS_ERROR = "OpenProcess: 5: Access is denied."
PROCESS_PATH = r"C:\Windows\example.exe"
MACHINE_POLICY_SOURCE = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer"
USER_POLICY_SOURCE = r"HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer"
LSA_SOURCE = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
LSA_PROTECTION = models.LsaProtectionObservation("configured_without_uefi_lock", LSA_SOURCE, 4, 4, 2)
INSTALLER_POLICY = models.InstallerPolicy(
    models.InstallerPolicyObservation("absent", MACHINE_POLICY_SOURCE, diagnostic="Registry key is missing"),
    models.InstallerPolicyObservation("disabled", USER_POLICY_SOURCE, 4, 4, 0),
)


@pytest.fixture
def collectors(monkeypatch):
    results = {
        "collect_tasks": (
            "windows_tasks", models.MetadataInventory((models.ScheduledTask(r"\Folder\Daily", "ready", True),))
        ),
        "collect_startup": (
            "windows_startup",
            models.MetadataInventory((models.StartupEntry("HKCU", "Run", "shared", "App", "%TEMP%/App"),))
        ),
        "collect_system": (
            "windows_system",
            models.MetadataInventory((
                models.SystemInfo("Professional", "24H2", 26100, 0, "x64", INSTALLER_POLICY, LSA_PROTECTION),
            )),
        ),
        "collect_local_users": (
            "windows_users", models.MetadataInventory((models.LocalUser("LocalUser", "S-1-5-21-123", True),))
        ),
        "collect_user_sessions": (
            "windows_users", models.MetadataInventory((models.UserSession(3, "User", "DOMAIN", "active", "rdp"),))
        ),
        "collect_token_context": (
            "windows_token",
            models.Token(account_name="ExampleUser", collection_errors=("Token error",)),
        ),
        "collect_services": (
            "windows_services",
            (
                models.ServiceRecord(
                    name="ExampleService",
                    display_name="Example Service",
                    can_change_config=True,
                    collection_errors=("Service error",),
                ),
            ),
        ),
        "collect_processes": (
            "windows_processes",
            (
                models.Process(
                    PID=123,
                    name="example.exe",
                    exec_path=PROCESS_PATH,
                    collection_errors=(PROCESS_ERROR,),
                ),
                models.Process(
                    PID=456,
                    name="other.exe",
                    exec_path=r"C:\Windows\other.exe",
                    run_as_account=r"EXAMPLE\OtherUser",
                ),
                models.Process(PID=50, name="name-only.exe", exec_path=""),
                models.Process(
                    PID=400,
                    name=None,
                    exec_path=None,
                    collection_errors=(HIDDEN_PROCESS_ERROR,),
                ),
                models.Process(
                    PID=30, name="", exec_path=None, run_as_account=r"EXAMPLE\User"
                ),
                models.Process(
                    PID=20, name=None, exec_path=r"C:\Windows\path-only.exe"
                ),
                models.Process(PID=500, name="", exec_path="", run_as_account=""),
            ),
        ),
    }
    mocks = {}
    modules = {}
    for name, (module_name, result) in results.items():
        module = modules.setdefault(module_name, ModuleType(f"escalene.collectors.{module_name}"))
        collector = Mock(return_value=result)
        setattr(module, name, collector)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        mocks[name] = collector
    return mocks


def run_cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["escalene", *args])
    runpy.run_module("escalene.main", run_name="__main__")


def test_console_entry_point_dispatches_verbose_all(collectors, monkeypatch):
    module = runpy.run_module("escalene.main")
    main = Mock()
    monkeypatch.setitem(module, "main", main)
    monkeypatch.setattr(sys, "argv", ["escalene", "--target", "all", "-V"])

    module["cli"]()

    main.assert_called_once_with(Namespace(target="all", verbose=True, format="text", output=None))


def test_console_entry_point_without_arguments_shows_help(collectors, monkeypatch, capsys):
    module = runpy.run_module("escalene.main")
    monkeypatch.setattr(sys, "argv", ["escalene"])

    with pytest.raises(SystemExit) as exit_info:
        module["cli"]()

    assert exit_info.value.code == 0
    assert "--target" in capsys.readouterr().out
    for collector in collectors.values():
        collector.assert_not_called()


@pytest.mark.parametrize("verbose", [False, True])
def test_all_collects_processes_and_reports_summary(
    collectors, monkeypatch, capsys, verbose
):
    scan_result = Mock(wraps=models.ScanResult)
    monkeypatch.setattr(models, "ScanResult", scan_result)

    run_cli(monkeypatch, "--target", "all", *(("-V",) if verbose else ()))

    for collector in collectors.values():
        collector.assert_called_once_with()
    scan_result.assert_called_once()
    assert scan_result.call_args.kwargs["processes"] == (
        collectors["collect_processes"].return_value
    )
    assert scan_result.call_args.kwargs["system"] == collectors["collect_system"].return_value

    output = capsys.readouterr().out
    assert "Windows system (collected)" in output
    assert "Native OS architecture: x64" in output
    assert "Account: ExampleUser" in output
    assert "Services collected: 1" in output
    assert "Processes collected: 7" in output.splitlines()
    assert "Records shown:" not in output
    assert "PID-only records hidden:" not in output
    assert "Collection errors:  4" in output
    assert "Target:   ExampleService" in output
    assert PROCESS_PATH not in output
    assert "other.exe" not in output
    if verbose:
        assert f"[PID: 123] {PROCESS_ERROR}" in output
        assert f"[PID: 400] {HIDDEN_PROCESS_ERROR}" in output
        assert "Token error" in output
        assert "Service error" in output
    else:
        assert PROCESS_ERROR not in output
        assert HIDDEN_PROCESS_ERROR not in output


def test_processes_verbose_prints_table_before_errors(collectors, monkeypatch, capsys):
    run_cli(monkeypatch, "--target", "processes", "-V")

    collectors["collect_processes"].assert_called_once_with()
    collectors["collect_token_context"].assert_not_called()
    collectors["collect_services"].assert_not_called()

    output = capsys.readouterr().out
    lines = output[output.index("Processes collected:"):].splitlines()
    assert lines[:3] == [
        "Processes collected: 7",
        "Records shown: 5",
        "PID-only records hidden: 2",
    ]
    details_index = lines.index("Collection error details")
    assert [row.split() for row in lines[3:details_index] if row.strip()] == [
        ["123", "example.exe", "Unavailable", PROCESS_PATH],
        ["456", "other.exe", r"EXAMPLE\OtherUser", r"C:\Windows\other.exe"],
        ["50", "name-only.exe", "Unavailable", "Unavailable"],
        ["30", "Unavailable", r"EXAMPLE\User", "Unavailable"],
        ["20", "Unavailable", "Unavailable", r"C:\Windows\path-only.exe"],
    ]
    assert lines[details_index + 1:] == [
        f"  [PID: 123] {PROCESS_ERROR}",
        f"  [PID: 400] {HIDDEN_PROCESS_ERROR}",
    ]


@pytest.mark.parametrize("all_hidden", [False, True])
def test_processes_verbose_omits_empty_table(
    collectors, monkeypatch, capsys, all_hidden
):
    process_collector = collectors["collect_processes"]
    process_collector.return_value = (
        (
            models.Process(
                PID=400,
                name=None,
                exec_path=None,
                collection_errors=(HIDDEN_PROCESS_ERROR,),
            ),
        )
        if all_hidden
        else ()
    )

    run_cli(monkeypatch, "--target", "processes", "-V")

    output = capsys.readouterr().out
    lines = output[output.index("Processes collected:"):].splitlines()
    count = int(all_hidden)
    assert lines[:3] == [
        f"Processes collected: {count}",
        "Records shown: 0",
        f"PID-only records hidden: {count}",
    ]
    remainder = [line for line in lines[3:] if line.strip()]
    if all_hidden:
        assert remainder == [
            "No process metadata available to display",
            "Collection error details",
            f"  [PID: 400] {HIDDEN_PROCESS_ERROR}",
        ]
    else:
        assert remainder == []


@pytest.mark.parametrize("target", ["token", "services", "processes"])
def test_other_targets_keep_their_dispatch(collectors, monkeypatch, capsys, target):
    run_cli(monkeypatch, "--target", target)

    assert collectors["collect_token_context"].call_count == (target != "processes")
    assert collectors["collect_services"].call_count == (target == "services")
    assert collectors["collect_processes"].call_count == (target == "processes")
    output = capsys.readouterr().out
    assert ("Processes collected: 7" in output.splitlines()) == (target == "processes")
    assert "Records shown:" not in output
    assert "PID-only records hidden:" not in output
    assert PROCESS_PATH not in output
    assert PROCESS_ERROR not in output
    assert HIDDEN_PROCESS_ERROR not in output


@pytest.mark.parametrize(
    "sid, admin, errors, expected_sid, expected_admin",
    [
        ("S-1-5-21-1-2-3-1001", True, (), "S-1-5-21-1-2-3-1001", "Yes"),
        ("S-1-5-21-1-2-3-1001", False, (), "S-1-5-21-1-2-3-1001", "No"),
        (
            None,
            None,
            ("TokenUser lookup failed", "Group check failed"),
            "Unavailable",
            "Unavailable",
        ),
    ],
)
def test_verbose_token_prints_collected_details(
    collectors, monkeypatch, capsys, sid, admin, errors, expected_sid, expected_admin
):
    collector = collectors["collect_token_context"]
    collector.return_value = models.Token(
        account_name="ExampleUser",
        user_SID=sid,
        is_local_admin=admin,
        collection_errors=errors,
    )

    run_cli(monkeypatch, "--target", "token", "-V")

    lines = capsys.readouterr().out.splitlines()
    assert f"User SID: {expected_sid}" in lines
    assert f"Administrators group enabled in effective token: {expected_admin}" in lines
    assert f"Collection errors: {len(errors)}" in lines
    assert [line for line in lines if line.startswith("  [Token] ")] == [
        f"  [Token] {error}" for error in errors
    ]
    collector.assert_called_once_with(include_privileges=True, include_groups=True)
    collectors["collect_services"].assert_not_called()
    collectors["collect_processes"].assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ("--target", "token"),
        ("--target", "all"),
        ("--target", "all", "-V"),
        ("--target", "services", "-V"),
        ("--target", "processes", "-V"),
    ],
)
def test_token_details_do_not_change_other_output(collectors, monkeypatch, capsys, args):
    collectors["collect_token_context"].return_value = models.Token(
        account_name="ExampleUser",
        user_SID="S-1-5-21-1-2-3-1001",
        is_local_admin=True,
        collection_errors=("Token error",),
    )

    run_cli(monkeypatch, *args)

    output = capsys.readouterr().out
    assert "User SID:" not in output
    assert "S-1-5-21-1-2-3-1001" not in output
    assert "Administrators group enabled in effective token:" not in output
    assert "Privileges:" not in output
    assert "Groups:" not in output
    collector = collectors["collect_token_context"]
    if args[1] == "processes":
        collector.assert_not_called()
    else:
        collector.assert_called_once_with()
    if args == ("--target", "token"):
        assert "Collection errors: 1" in output
        assert "[Token] Token error" not in output


class FakeWindowsError(Exception):
    def __init__(self, code, message):
        super().__init__(code, message)
        self.winerror = code
        self.strerror = message


@pytest.fixture
def service_api(collectors, monkeypatch):
    win32 = ModuleType("win32")
    service = Mock(SC_MANAGER_CONNECT=1, SC_MANAGER_ENUMERATE_SERVICE=4)
    win32.win32service = service
    errors = ModuleType("pywintypes")
    errors.error = FakeWindowsError
    monkeypatch.setitem(sys.modules, "win32", win32)
    monkeypatch.setitem(sys.modules, "pywintypes", errors)
    monkeypatch.setitem(sys.modules, "winerror", ModuleType("winerror"))
    module_name = "escalene.collectors.windows_services"
    with monkeypatch.context() as context:
        context.delitem(sys.modules, module_name)
        real_collector = runpy.run_module(module_name)["collect_services"]
    collectors["collect_services"].side_effect = real_collector
    return service


@pytest.mark.parametrize("target", ["all", "services"])
@pytest.mark.parametrize("failed_call", ["OpenSCManager", "EnumServicesStatus", None])
@pytest.mark.parametrize("verbose", [False, True])
def test_service_enumeration_handles_failure_and_empty_inventory(
    service_api, monkeypatch, capsys, target, failed_call, verbose
):
    service_api.EnumServicesStatus.return_value = ()
    if failed_call:
        getattr(service_api, failed_call).side_effect = FakeWindowsError(5, "Access is denied")

    run_cli(monkeypatch, "--target", target, *(("-V",) if verbose else ()))

    service_api.OpenSCManager.assert_called_once_with(None, None, 5)
    if failed_call == "OpenSCManager":
        service_api.EnumServicesStatus.assert_not_called()
        service_api.CloseServiceHandle.assert_not_called()
    else:
        manager = service_api.OpenSCManager.return_value
        service_api.EnumServicesStatus.assert_called_once_with(
            manager, service_api.SERVICE_WIN32, service_api.SERVICE_STATE_ALL
        )
        service_api.CloseServiceHandle.assert_called_once_with(manager)
    service_api.OpenService.assert_not_called()

    lines = capsys.readouterr().out.splitlines()
    assert ("Account: ExampleUser" in lines) == (target == "all")
    assert ("Processes collected: 7" in lines) == (target == "all")
    assert ("  [Token] Token error" in lines) == verbose
    assert (f"  [PID: 123] {PROCESS_ERROR}" in lines) == (verbose and target == "all")
    record_errors = 3 if target == "all" else 1
    assert f"Collection errors:  {record_errors + int(failed_call is not None)}" in lines
    if failed_call:
        assert lines.count(f"Service inventory unavailable: {failed_call}: 5: Access is denied") == 1
        assert "Findings:           Service checks skipped" in lines
        assert "Services collected: 0" not in lines
        assert "No findings from the checks completed." not in lines
    else:
        assert "Services collected: 0" in lines
        assert "Findings:           0" in lines
        assert "No findings from the checks completed." in lines


@pytest.fixture
def enum_processes(collectors, monkeypatch):
    win32 = ModuleType("win32")
    win32.win32process = Mock()
    win32.win32api = Mock()
    win32.win32security = Mock()
    errors = ModuleType("pywintypes")
    errors.error = FakeWindowsError
    monkeypatch.setitem(sys.modules, "win32", win32)
    monkeypatch.setitem(sys.modules, "win32con", ModuleType("win32con"))
    monkeypatch.setitem(sys.modules, "pywintypes", errors)
    token = sys.modules["escalene.collectors.windows_token"]
    monkeypatch.setattr(token, "Get_Token_Information_TU", Mock(), raising=False)
    monkeypatch.setattr(token, "Look_Up_Account_SID", Mock(), raising=False)
    module_name = "escalene.collectors.windows_processes"
    with monkeypatch.context() as context:
        context.delitem(sys.modules, module_name)
        real_collector = runpy.run_module(module_name)["collect_processes"]
    collectors["collect_processes"].side_effect = real_collector
    return win32.win32process.EnumProcesses


@pytest.mark.parametrize("target", ["all", "processes"])
@pytest.mark.parametrize("fails", [True, False])
def test_process_enumeration_failure_and_empty_inventory(
    enum_processes, monkeypatch, capsys, target, fails
):
    enum_processes.return_value = ()
    if fails:
        enum_processes.side_effect = FakeWindowsError(5, "Access is denied")
    run_cli(monkeypatch, "--target", target)

    enum_processes.assert_called_once_with()
    lines = capsys.readouterr().out.splitlines()
    diagnostic = "Process inventory unavailable: EnumProcesses: 5: Access is denied"
    assert lines.count(diagnostic) == int(fails)
    assert ("Processes collected: 0" in lines) == (not fails)
    if target == "all":
        assert "Account: ExampleUser" in lines
        assert "Services collected: 1" in lines
        assert "Target:   ExampleService" in lines
        assert f"Collection errors:  {2 + int(fails)}" in lines


@pytest.fixture
def token_api(collectors, monkeypatch):
    win32 = ModuleType("win32")
    win32.win32api = Mock()
    win32.win32security = Mock()
    security = win32.win32security
    security.TokenElevationTypeDefault = 1
    security.TokenElevationTypeFull = 2
    security.TokenElevationTypeLimited = 3
    security.SE_GROUP_MANDATORY = 0x01
    security.SE_GROUP_ENABLED_BY_DEFAULT = 0x02
    security.SE_GROUP_ENABLED = 0x04
    security.SE_GROUP_OWNER = 0x08
    security.SE_GROUP_USE_FOR_DENY_ONLY = 0x10
    security.SE_GROUP_INTEGRITY = 0x20
    security.SE_GROUP_INTEGRITY_ENABLED = 0x40
    security.SE_GROUP_RESOURCE = 0x20000000
    security.SE_GROUP_LOGON_ID = -0x40000000
    constants = ModuleType("win32con")
    constants.TOKEN_QUERY = 8
    constants.SE_PRIVILEGE_ENABLED_BY_DEFAULT = 1
    constants.SE_PRIVILEGE_ENABLED = 2
    errors = ModuleType("pywintypes")
    errors.error = FakeWindowsError
    error_codes = ModuleType("winerror")
    error_codes.ERROR_NONE_MAPPED = 1332

    process = object()
    token = object()
    sid = object()
    integrity_sid = Mock()
    integrity_sid.GetSubAuthorityCount.return_value = 1
    integrity_sid.GetSubAuthority.return_value = 0x2000
    win32.win32api.GetCurrentProcess.return_value = process
    security.OpenProcessToken.return_value = token
    security.ConvertSidToStringSid.return_value = "S-1-5-21-1-2-3-1001"
    security.LookupAccountSid.return_value = ("ExampleUser", "EXAMPLE", 1)
    security.CheckTokenMembership.return_value = True
    token_info = {
        security.TokenUser: (sid, 0),
        security.TokenElevation: 1,
        security.TokenElevationType: security.TokenElevationTypeFull,
        security.TokenIntegrityLevel: (integrity_sid, 0),
        security.TokenPrivileges: (),
        security.TokenGroups: (),
    }

    def get_token_information(handle, info_class):
        assert handle is token
        win32.win32api.CloseHandle.assert_not_called()
        value = token_info[info_class]
        if isinstance(value, Exception):
            raise value
        return value

    security.GetTokenInformation.side_effect = get_token_information
    for name, module in (
        ("win32", win32), ("win32con", constants), ("pywintypes", errors), ("winerror", error_codes)
    ):
        monkeypatch.setitem(sys.modules, name, module)
    module_name = "escalene.collectors.windows_token"
    with monkeypatch.context() as context:
        context.delitem(sys.modules, module_name)
        real_collector = runpy.run_module(module_name)["collect_token_context"]
    collectors["collect_token_context"].side_effect = real_collector

    yield security, constants, token_info

    security.OpenProcessToken.assert_called_once_with(process, constants.TOKEN_QUERY)
    if security.OpenProcessToken.side_effect is None:
        win32.win32api.CloseHandle.assert_called_once_with(token)
    else:
        win32.win32api.CloseHandle.assert_not_called()


@pytest.mark.parametrize(
    ("rid", "label"),
    [
        (0x0000, "Untrusted"),
        (0x1000, "Low"),
        (0x2000, "Medium"),
        (0x2100, "Medium Plus"),
        (0x3000, "High"),
        (0x4000, "System"),
        (0x5000, "Protected Process"),
        (0x6ABC, "Unknown (0x6abc)"),
    ],
)
def test_token_integrity_uses_last_sid_subauthority(collectors, token_api, rid, label):
    security, _, token_info = token_api
    integrity_sid, _ = token_info[security.TokenIntegrityLevel]
    integrity_sid.GetSubAuthorityCount.return_value = 3
    integrity_sid.GetSubAuthority.return_value = rid

    token = collectors["collect_token_context"]()

    assert token.integrity_level == label
    integrity_sid.GetSubAuthority.assert_called_once_with(2)


@pytest.mark.parametrize(
    ("value", "label"), [(1, "Default"), (2, "Full"), (3, "Limited"), (99, "Unknown (99)")]
)
def test_token_elevation_type_is_read_independently_of_token_elevation(
    collectors, token_api, value, label
):
    security, _, token_info = token_api
    token_info[security.TokenElevation] = 0
    token_info[security.TokenElevationType] = value

    token = collectors["collect_token_context"]()

    assert token.elevation_type == label
    assert token.is_elevated is False
    assert not token.collection_errors


@pytest.mark.parametrize("report_format", ["text", "json"])
@pytest.mark.parametrize(
    "failed_query", [None, "TokenElevation", "TokenElevationType", "TokenIntegrityLevel"]
)
def test_token_summary_reports_integrity_and_elevation_type_independently(
    token_api, monkeypatch, capsys, report_format, failed_query
):
    security, _, token_info = token_api
    if failed_query is not None:
        token_info[getattr(security, failed_query)] = FakeWindowsError(5, "Access is denied")

    run_cli(monkeypatch, "--target", "token", "--format", report_format)

    output = capsys.readouterr().out
    is_elevated = None if failed_query == "TokenElevation" else True
    elevation_type = None if failed_query == "TokenElevationType" else "Full"
    integrity_level = None if failed_query == "TokenIntegrityLevel" else "Medium"
    if report_format == "json":
        (token,) = json.loads(output)["inventories"]["token"]["records"]
        assert token["is_elevated"] is is_elevated
        assert token["elevation_type"] == elevation_type
        assert token["integrity_level"] == integrity_level
        assert token["collection_errors"] == (
            [f"{failed_query}\\5: Access is denied"] if failed_query else []
        )
    else:
        lines = output.splitlines()
        assert f"Elevated: {is_elevated}" in lines
        assert f"Elevation type: {elevation_type or 'Unavailable'}" in lines
        assert f"Integrity: {integrity_level or 'Unavailable'}" in lines
        assert f"Collection errors: {int(failed_query is not None)}" in lines


@pytest.mark.parametrize(
    "args",
    [("-V",), ("--format", "json"), ("--format", "json", "-V")],
)
def test_token_reports_privilege_states_and_descriptions(
    token_api, monkeypatch, capsys, args
):
    security, flags, token_info = token_api
    token_info[security.TokenPrivileges] = (
        (10, flags.SE_PRIVILEGE_ENABLED),
        (40, flags.SE_PRIVILEGE_ENABLED),
        (20, flags.SE_PRIVILEGE_ENABLED_BY_DEFAULT),
        (30, flags.SE_PRIVILEGE_ENABLED | flags.SE_PRIVILEGE_ENABLED_BY_DEFAULT),
        (50, 0),
    )
    security.LookupPrivilegeName.side_effect = (
        "SeShutdownPrivilege",
        FakeWindowsError(1313, "No such privilege"),
        "SeBackupPrivilege",
        "SeChangeNotifyPrivilege",
        "SeExampleFuturePrivilege",
    )
    run_cli(monkeypatch, "--target", "token", *args)
    output = capsys.readouterr().out
    error = "LookupPrivilegeName (LUID 40): 1313: No such privilege"
    if args == ("-V",):
        assert output.split("Privileges:\n", 1)[1].splitlines() == [
            "  LUID 40: Enabled",
            "  SeBackupPrivilege: Disabled - Read files and directories for backup.",
            "  SeChangeNotifyPrivilege: Enabled - Receive file change notifications and bypass directory traversal checks.",
            "  SeExampleFuturePrivilege: Disabled",
            "  SeShutdownPrivilege: Enabled - Shut down the local computer.",
            f"  [Token] {error}",
        ]
        assert "Collection errors: 1" in output.splitlines()
    else:
        token, = json.loads(output)["inventories"]["token"]["records"]
        assert token["collection_errors"] == [error]
        assert [
            (row["luid"], row["attributes"], row["name"], row["is_enabled"], row["description"])
            for row in token["privileges"]
        ] == [
            (10, 2, "SeShutdownPrivilege", True, "Shut down the local computer."),
            (40, 2, None, True, None),
            (20, 1, "SeBackupPrivilege", False, "Read files and directories for backup."),
            (
                30, 3, "SeChangeNotifyPrivilege", True,
                "Receive file change notifications and bypass directory traversal checks.",
            ),
            (50, 0, "SeExampleFuturePrivilege", False, None),
        ]
    assert [call.args for call in security.LookupPrivilegeName.call_args_list] == [
        (None, 10), (None, 40), (None, 20), (None, 30), (None, 50)
    ]


@pytest.mark.parametrize("args", [("-V",), ("--format", "json")])
@pytest.mark.parametrize("query_fails", [False, True])
def test_token_distinguishes_empty_and_unavailable_privileges(
    token_api, monkeypatch, capsys, query_fails, args
):
    security, _, token_info = token_api
    if query_fails:
        token_info[security.TokenPrivileges] = FakeWindowsError(5, "Access is denied")
    run_cli(monkeypatch, "--target", "token", *args)
    output = capsys.readouterr().out

    error = "TokenPrivileges: 5: Access is denied"
    if args == ("-V",):
        lines = output.splitlines()
        assert "Account: EXAMPLE\\ExampleUser" in lines
        assert "User SID: S-1-5-21-1-2-3-1001" in lines
        assert "Elevated: True" in lines
        assert "Integrity: Medium" in lines
        assert "Administrators group enabled in effective token: Yes" in lines
        assert f"Collection errors: {int(query_fails)}" in lines
        if query_fails:
            assert "  Privilege inventory unavailable" in lines
            assert lines.count(f"  [Token] {error}") == 1
        else:
            assert "  No privileges present" in lines
            assert not any(line.startswith("  [Token] ") for line in lines)
    else:
        token, = json.loads(output)["inventories"]["token"]["records"]
        assert token["privileges"] == (None if query_fails else [])
        assert token["collection_errors"] == ([error] if query_fails else [])
        assert token["groups"] == []
    security.LookupPrivilegeName.assert_not_called()


def test_token_collector_skips_detail_queries_by_default(collectors, token_api):
    security, _, _ = token_api
    result = collectors["collect_token_context"]()
    assert result.privileges is None
    assert result.groups is None
    queries = [call.args[1] for call in security.GetTokenInformation.call_args_list]
    assert security.TokenPrivileges not in queries
    assert security.TokenGroups not in queries
    security.LookupPrivilegeName.assert_not_called()


@pytest.mark.parametrize("target", ["all", "services", "token"])
@pytest.mark.parametrize("verbose", [False, True])
def test_json_requests_group_and_privilege_details_only_for_token_target(
    collectors, token_api, monkeypatch, capsys, target, verbose
):
    security, _, _ = token_api
    args = ("-V",) if verbose else ()
    run_cli(monkeypatch, "--target", target, "--format", "json", *args)

    token, = json.loads(capsys.readouterr().out)["inventories"]["token"]["records"]
    assert token["groups"] == ([] if target == "token" else None)
    assert token["privileges"] == ([] if target == "token" else None)
    queries = [call.args[1] for call in security.GetTokenInformation.call_args_list]
    assert queries.count(security.TokenGroups) == int(target == "token")
    assert queries.count(security.TokenPrivileges) == int(target == "token")
    if target == "token":
        collectors["collect_token_context"].assert_called_once_with(
            include_privileges=True, include_groups=True
        )
    else:
        collectors["collect_token_context"].assert_called_once_with()


@pytest.mark.parametrize("report_format", ["text", "json"])
def test_token_groups_preserve_sids_and_decode_unsigned_attributes(
    token_api, monkeypatch, capsys, report_format
):
    security, _, token_info = token_api
    group_sids = [object() for _ in range(4)]
    sid_strings = ["S-1-5-32-545", "S-1-5-5-0-42", "S-1-5-11", "S-1-5-32-546"]
    token_info[security.TokenGroups] = tuple(zip(group_sids, (0x2000008F, -0x40000000, 0x40000060, 0x10)))
    security.ConvertSidToStringSid.side_effect = ["S-1-5-21-1-2-3-1001", *sid_strings]
    security.LookupAccountSid.side_effect = [
        ("ExampleUser", "EXAMPLE", 1),
        ("Grüppe", "DÖM", 4),
        FakeWindowsError(1332, "No account mapping"),
        ("Authentifiés", "", 5),
        FakeWindowsError(5, "Access is denied"),
    ]

    run_cli(monkeypatch, "--target", "token", "-V", "--format", report_format)

    output = capsys.readouterr().out
    first_flags = [
        "SE_GROUP_MANDATORY", "SE_GROUP_ENABLED_BY_DEFAULT", "SE_GROUP_ENABLED",
        "SE_GROUP_OWNER", "SE_GROUP_RESOURCE",
    ]
    error = "TokenGroups LookupAccountSid (S-1-5-32-546): 5: Access is denied"
    if report_format == "json":
        token, = json.loads(output)["inventories"]["token"]["records"]
        assert token["groups"] == [
            {
                "sid": sid_strings[0], "account_name": "DÖM\\Grüppe",
                "attributes": 0x2000008F, "flags": first_flags,
            },
            {
                "sid": sid_strings[1], "account_name": None,
                "attributes": 0xC0000000, "flags": ["SE_GROUP_LOGON_ID"],
            },
            {
                "sid": sid_strings[2], "account_name": "Authentifiés",
                "attributes": 0x40000060, "flags": ["SE_GROUP_INTEGRITY", "SE_GROUP_INTEGRITY_ENABLED"],
            },
            {
                "sid": sid_strings[3], "account_name": None,
                "attributes": 0x10, "flags": ["SE_GROUP_USE_FOR_DENY_ONLY"],
            },
        ]
        assert token["collection_errors"] == [error]
    else:
        assert output.split("Groups:\n", 1)[1].split("Privileges:", 1)[0].splitlines() == [
            f"  DÖM\\Grüppe (S-1-5-32-545) [0x2000008f] {', '.join(first_flags)}",
            "  S-1-5-5-0-42 [0xc0000000] SE_GROUP_LOGON_ID",
            "  Authentifiés (S-1-5-11) [0x40000060] SE_GROUP_INTEGRITY, SE_GROUP_INTEGRITY_ENABLED",
            "  S-1-5-32-546 [0x00000010] SE_GROUP_USE_FOR_DENY_ONLY",
        ]
        assert [line for line in output.splitlines() if line.startswith("  [Token] ")] == [
            f"  [Token] {error}"
        ]
    assert [call.args for call in security.ConvertSidToStringSid.call_args_list[1:]] == [
        (sid,) for sid in group_sids
    ]
    assert [call.args for call in security.LookupAccountSid.call_args_list[1:]] == [
        (None, sid) for sid in group_sids
    ]


def test_group_sid_conversion_failure_preserves_account_and_flags(collectors, token_api):
    security, _, token_info = token_api
    token_info[security.TokenGroups] = ((object(), 0), (object(), 0x80000000))
    security.ConvertSidToStringSid.side_effect = [
        "S-1-5-21-1-2-3-1001", FakeWindowsError(1337, "Invalid SID"), "S-1-5-32-545",
    ]
    security.LookupAccountSid.side_effect = [
        ("ExampleUser", "EXAMPLE", 1), ("Local", "", 4), ("Users", "BUILTIN", 4),
    ]

    token = collectors["collect_token_context"](include_groups=True)

    assert token.groups == (
        models.TokenGroup(None, "Local", 0, ()),
        models.TokenGroup("S-1-5-32-545", r"BUILTIN\Users", 0x80000000, ()),
    )
    assert token.collection_errors == ["TokenGroups entry 1 ConvertSidToStringSid: 1337: Invalid SID"]


@pytest.mark.parametrize("report_format", ["text", "json"])
@pytest.mark.parametrize("query_fails", [False, True])
def test_token_reports_empty_or_unavailable_group_inventory(
    token_api, monkeypatch, capsys, report_format, query_fails
):
    security, _, token_info = token_api
    if query_fails:
        token_info[security.TokenGroups] = FakeWindowsError(5, "Access is denied")

    run_cli(monkeypatch, "--target", "token", "-V", "--format", report_format)

    output = capsys.readouterr().out
    error = "TokenGroups: 5: Access is denied"
    if report_format == "json":
        token, = json.loads(output)["inventories"]["token"]["records"]
        assert token["groups"] == (None if query_fails else [])
        assert token["privileges"] == []
        assert token["integrity_level"] == "Medium"
        assert token["collection_errors"] == ([error] if query_fails else [])
    else:
        message = "Group inventory unavailable" if query_fails else "No groups present"
        assert f"Groups:\n  {message}\n" in output
        assert "No privileges present" in output
        assert "Integrity: Medium" in output
        assert (f"  [Token] {error}" in output) == query_fails
    security.ConvertSidToStringSid.assert_called_once()
    security.LookupAccountSid.assert_called_once()


@pytest.mark.parametrize("target", ["all", "services", "token", "processes", "tasks", "startup", "system", "users"])
def test_json_report_contains_requested_inventories(collectors, monkeypatch, capsys, target):
    run_cli(monkeypatch, "--target", target, "--format", "json")
    report = json.loads(capsys.readouterr().out)
    assert report["target"] == target
    assert report["schema_version"] == 1
    inventories = report["inventories"]
    for name in ("token", "services", "processes", "tasks", "startup", "system", "users", "sessions"):
        requested = target in ("all", name) or (target == "services" and name == "token")
        if name == "sessions":
            requested = target in ("all", "users")
        assert inventories[name]["status"] == ("collected" if requested else "not_requested")
        assert bool(inventories[name]["records"]) == requested
        assert inventories[name]["error"] is None
    if target in ("all", "services"):
        assert inventories["services"]["records"][0]["collection_errors"] == ["Service error"]
        assert report["findings"][0]["target"] == "ExampleService"
    if target in ("all", "processes"):
        assert inventories["processes"]["records"][0]["exec_path"] == PROCESS_PATH
    if target in ("all", "tasks"):
        assert inventories["tasks"]["records"] == [{"path": r"\Folder\Daily", "state": "ready", "enabled": True}]
    if target in ("all", "startup"):
        assert inventories["startup"]["records"][0]["command"] == "%TEMP%/App"
    if target in ("all", "system"):
        assert inventories["system"]["records"] == [{
            "edition": "Professional",
            "display_version": "24H2",
            "build_number": 26100,
            "update_build_revision": 0,
            "native_architecture": "x64",
            "installer_policy": {
                "machine": {
                    "state": "absent", "source": MACHINE_POLICY_SOURCE, "registry_type": None,
                    "byte_length": None, "value": None, "diagnostic": "Registry key is missing",
                },
                "current_user": {
                    "state": "disabled", "source": USER_POLICY_SOURCE, "registry_type": 4,
                    "byte_length": 4, "value": 0, "diagnostic": None,
                },
            },
            "lsa_protection": {
                "state": "configured_without_uefi_lock", "source": LSA_SOURCE, "registry_type": 4,
                "byte_length": 4, "value": 2, "diagnostic": None,
            },
        }]
    if target in ("tasks", "startup", "system"):
        assert report["findings"] == []
        for name, collector in collectors.items():
            assert collector.call_count == int(name == f"collect_{target}")
    if target in ("all", "users"):
        assert inventories["users"]["records"] == [
            {"username": "LocalUser", "sid": "S-1-5-21-123", "enabled": True},
        ]
        assert inventories["sessions"]["records"] == [
            {"session_id": 3, "username": "User", "domain": "DOMAIN", "state": "active", "connection": "rdp"},
        ]
    if target == "users":
        assert not report["findings"]
        for name, collector in collectors.items():
            assert collector.call_count == int(name in ("collect_local_users", "collect_user_sessions"))


@pytest.mark.parametrize("target", ["all", "users"])
@pytest.mark.parametrize("verbose", [False, True])
def test_user_inventory_text(collectors, monkeypatch, capsys, target, verbose):
    run_cli(monkeypatch, "--target", target, *(("-V",) if verbose else ()))
    output = capsys.readouterr().out
    assert "Local users (collected): 1" in output
    assert "User sessions (collected): 1" in output
    assert ("LocalUser: Enabled" in output) == (target == "users" or verbose)
    assert (r"Session 3: DOMAIN\User (active)" in output) == (target == "users" or verbose)
    assert ("SID: S-1-5-21-123" in output) == verbose
    assert ("Connection: rdp" in output) == verbose


@pytest.mark.parametrize("target", ["all", "users"])
@pytest.mark.parametrize("failed", ["users", "sessions"])
def test_user_inventory_independent_states(collectors, monkeypatch, capsys, target, failed):
    collector_names = {"users": "collect_local_users", "sessions": "collect_user_sessions"}
    headings = {"users": "Local users", "sessions": "User sessions"}
    error = f"{failed} enumeration denied"
    for inventory_name, collector_name in collector_names.items():
        collectors[collector_name].return_value = models.MetadataInventory(
            errors=(error,) if inventory_name == failed else (),
        )
    run_cli(monkeypatch, "--target", target, "--format", "json")
    inventories = json.loads(capsys.readouterr().out)["inventories"]
    for inventory_name in collector_names:
        assert inventories[inventory_name] == {
            "status": "unavailable" if inventory_name == failed else "collected",
            "records": [], "error": error if inventory_name == failed else None,
        }
    run_cli(monkeypatch, "--target", target)
    output = capsys.readouterr().out
    for inventory_name, heading in headings.items():
        status = "unavailable" if inventory_name == failed else "collected"
        assert f"{heading} ({status}): 0" in output
    assert error in output


def test_user_partial_observations(collectors, monkeypatch, capsys):
    collectors["collect_local_users"].return_value = models.MetadataInventory(
        (models.LocalUser("DisabledUser", None, False),), ("SID denied",), True,
    )
    collectors["collect_user_sessions"].return_value = models.MetadataInventory(
        (models.UserSession(7, None, "DOMAIN", "disconnected", None),), ("user name denied",), True,
    )
    run_cli(monkeypatch, "--target", "users", "-V", "--format", "json")
    inventories = json.loads(capsys.readouterr().out)["inventories"]
    assert inventories["users"] == {"status": "partial", "records": [
        {"username": "DisabledUser", "sid": None, "enabled": False},
    ], "error": "SID denied"}
    assert inventories["sessions"] == {"status": "partial", "records": [
        {"session_id": 7, "username": None, "domain": "DOMAIN", "state": "disconnected", "connection": None},
    ], "error": "user name denied"}
    run_cli(monkeypatch, "--target", "users", "-V")
    output = capsys.readouterr().out
    assert "DisabledUser: Disabled" in output
    assert "SID: Unavailable" in output
    assert r"Session 7: DOMAIN\User unavailable (disconnected)" in output
    assert "Connection: Unavailable" in output


@pytest.mark.parametrize("report_format", ["text", "json"])
def test_users_report_file_matches_stdout(collectors, monkeypatch, capsys, tmp_path, report_format):
    collectors["collect_local_users"].return_value = models.MetadataInventory(
        (models.LocalUser("Zoë 東京", "S-1-5-21-123", True),),
    )
    args = ("--target", "users", "-V", "--format", report_format)
    run_cli(monkeypatch, *args)
    expected = capsys.readouterr().out
    path = tmp_path / "users report"
    run_cli(monkeypatch, *args, "--output", str(path))
    assert capsys.readouterr().out == ""
    assert path.read_text(encoding="utf-8") == expected
    if report_format == "json":
        records = json.loads(expected)["inventories"]["users"]["records"]
        assert records[0]["username"] == "Zoë 東京"
    else:
        assert "Zoë 東京" in expected


@pytest.mark.parametrize("verbose", [False, True])
def test_system_text_shows_evidence_and_verbose_diagnostics(collectors, monkeypatch, capsys, verbose):
    error = "DisplayVersion: registry value is missing"
    machine_error = f"AlwaysInstallElevated ({MACHINE_POLICY_SOURCE}): Access is denied"
    policy = models.InstallerPolicy(
        models.InstallerPolicyObservation("unavailable", MACHINE_POLICY_SOURCE, diagnostic="Access is denied"),
        models.InstallerPolicyObservation(
            "unexpected", USER_POLICY_SOURCE, 4, 4, 2, "Unexpected REG_DWORD value (expected 0 or 1)",
        ),
    )
    collectors["collect_system"].return_value = models.MetadataInventory(
        (models.SystemInfo("Professional", None, 26100, 0, "ARM64", policy),), (error, machine_error),
    )
    args = ("-V",) if verbose else ()
    run_cli(monkeypatch, "--target", "system", *args)

    output = capsys.readouterr().out
    assert "Windows system (partial)" in output
    assert "Edition: Professional" in output
    assert "Display version: Unavailable" in output
    assert "OS build number: 26100" in output
    assert "Update Build Revision: 0" in output
    assert "Native OS architecture: ARM64" in output
    assert (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" in output) == verbose
    assert ("IsWow64Process2" in output) == verbose
    assert (error in output) == verbose
    assert "Windows Installer policy" in output
    assert output.count("AlwaysInstallElevated (Machine): Unavailable") == 1
    assert output.count("AlwaysInstallElevated (User): Unexpected") == 1
    assert (f"Source: {MACHINE_POLICY_SOURCE}" in output) == verbose
    assert (f"Source: {USER_POLICY_SOURCE}" in output) == verbose
    assert ("Registry type: REG_DWORD (4)" in output) == verbose
    assert ("Byte length: 4" in output) == verbose
    assert ("Value: 2" in output) == verbose
    assert ("Unexpected REG_DWORD value (expected 0 or 1)" in output) == verbose
    assert output.count("Access is denied") == int(verbose)


@pytest.mark.parametrize("verbose", [False, True])
@pytest.mark.parametrize(
    ("state", "label", "kind", "length", "value", "diagnostic"),
    [
        ("explicit_zero", "Explicit zero configuration", 4, 4, 0, None),
        ("configured_with_uefi_lock", "Configured with UEFI lock", 4, 4, 1, None),
        ("configured_without_uefi_lock", "Configured without UEFI lock (where supported)", 4, 4, 2, None),
        ("absent", "Absent", None, None, None, "Registry value is missing"),
        ("unexpected", "Unexpected", 1, 10, None, "Unexpected registry type (expected REG_DWORD)"),
        ("unavailable", "Unavailable", None, None, None, "Access denied"),
    ],
)
def test_system_text_shows_lsa_configuration(
    collectors, monkeypatch, capsys, verbose, state, label, kind, length, value, diagnostic,
):
    observation = models.LsaProtectionObservation(state, LSA_SOURCE, kind, length, value, diagnostic)
    errors = (f"RunAsPPL ({LSA_SOURCE}): {diagnostic}",) if state == "unavailable" else ()
    collectors["collect_system"].return_value = models.MetadataInventory(
        (models.SystemInfo(lsa_protection=observation),), errors,
    )

    run_cli(monkeypatch, "--target", "system", *(("-V",) if verbose else ()))

    output = capsys.readouterr().out
    _, _, lsa_section = output.partition("\nLSA protection configuration\n")
    expected = [f"  RunAsPPL: {label}"]
    if verbose:
        expected.append(f"    Source: {LSA_SOURCE}")
        if kind is not None:
            expected.append(f"    Registry type: {'REG_DWORD (4)' if kind == 4 else kind}")
        if length is not None:
            expected.append(f"    Byte length: {length}")
        if value is not None:
            expected.append(f"    Value: {value}")
        if diagnostic is not None and state != "unavailable":
            expected.append(f"    {diagnostic}")
        expected.append("    Runtime LSASS protection: Unassessed")
    assert lsa_section.splitlines() == expected
    if diagnostic:
        assert output.count(diagnostic) == int(verbose)


def test_system_json_partial_and_unavailable_reports(collectors, monkeypatch, capsys, tmp_path):
    error = f"AlwaysInstallElevated ({MACHINE_POLICY_SOURCE}): Access is denied"
    lsa_error = f"RunAsPPL ({LSA_SOURCE}): RegQueryValueExW failed (Windows error 5)"
    policy = models.InstallerPolicy(
        models.InstallerPolicyObservation("unavailable", MACHINE_POLICY_SOURCE, diagnostic="Access is denied"),
        models.InstallerPolicyObservation(
            "unexpected", USER_POLICY_SOURCE, 1, 10, diagnostic="Unexpected registry type (expected REG_DWORD)",
        ),
    )
    lsa = models.LsaProtectionObservation(
        "unavailable", LSA_SOURCE, diagnostic="RegQueryValueExW failed (Windows error 5)",
    )
    collectors["collect_system"].return_value = models.MetadataInventory(
        (models.SystemInfo(update_build_revision=0, installer_policy=policy, lsa_protection=lsa),),
        (error, lsa_error),
    )
    output = tmp_path / "system.json"
    run_cli(monkeypatch, "--target", "system", "--format", "json", "--output", str(output))

    assert capsys.readouterr().out == ""
    raw_report = output.read_text(encoding="utf-8")
    run_cli(monkeypatch, "--target", "system", "-V", "--format", "json")
    assert capsys.readouterr().out == raw_report
    report = json.loads(raw_report)
    assert report["schema_version"] == 1
    assert report["inventories"]["system"] == {
        "status": "partial",
        "records": [{
            "edition": None,
            "display_version": None,
            "build_number": None,
            "update_build_revision": 0,
            "native_architecture": None,
            "installer_policy": {
                "machine": {
                    "state": "unavailable", "source": MACHINE_POLICY_SOURCE, "registry_type": None,
                    "byte_length": None, "value": None, "diagnostic": "Access is denied",
                },
                "current_user": {
                    "state": "unexpected", "source": USER_POLICY_SOURCE, "registry_type": 1,
                    "byte_length": 10, "value": None, "diagnostic": "Unexpected registry type (expected REG_DWORD)",
                },
            },
            "lsa_protection": {
                "state": "unavailable", "source": LSA_SOURCE, "registry_type": None,
                "byte_length": None, "value": None, "diagnostic": "RegQueryValueExW failed (Windows error 5)",
            },
        }],
        "error": "\n".join((error, lsa_error)),
    }

    collectors["collect_system"].return_value = models.MetadataInventory(errors=("all system queries failed",))
    run_cli(monkeypatch, "--target", "all", "--format", "json")
    inventories = json.loads(capsys.readouterr().out)["inventories"]
    assert inventories["system"] == {
        "status": "unavailable", "records": [], "error": "all system queries failed",
    }
    assert inventories["processes"]["status"] == "collected"


@pytest.mark.parametrize("target, expected", [("tasks", "Daily"), ("startup", "%TEMP%/App")])
def test_metadata_target_displays_records(collectors, monkeypatch, capsys, target, expected):
    run_cli(monkeypatch, "--target", target)
    assert expected in capsys.readouterr().out


def test_combined_text_groups_metadata_under_its_heading(collectors, monkeypatch, capsys):
    run_cli(monkeypatch, "--target", "all", "-V")
    text = capsys.readouterr().out
    task_heading = text.index("Scheduled tasks (collected)")
    startup_heading = text.index("Startup entries (collected)")
    assert task_heading < text.index(r"\Folder") < text.index("Daily") < startup_heading < text.index("%TEMP%/App")

    run_cli(monkeypatch, "--target", "all")
    text = capsys.readouterr().out
    assert "Daily" not in text and "%TEMP%/App" not in text
    policy_heading = text.index("Windows Installer policy")
    assert text.index("Windows system (collected)") < policy_heading
    assert policy_heading < text.index("AlwaysInstallElevated (Machine): Absent")
    assert policy_heading < text.index("AlwaysInstallElevated (User): Disabled")
    assert policy_heading < text.index("LSA protection configuration") < text.index(
        "RunAsPPL: Configured without UEFI lock (where supported)"
    )


def test_task_groups_and_windows_subtree(collectors, monkeypatch, capsys):
    records = tuple(models.ScheduledTask(path, state, enabled) for path, state, enabled in [
        (r"\Vendor\Small", "ready", True),
        (r"\Microsoft\WindowsBackup\Visible", "disabled", False),
        (r"\AtRoot", "running", True),
        (r"\microsoft\WINDOWS\Nested\Inside", "queued", True),
        (r"\Vendor\Longer task name", "running", False),
        (r"\Microsoft\Windows\Direct", "disabled", False),
    ])
    collectors["collect_tasks"].return_value = models.MetadataInventory(records)
    run_cli(monkeypatch, "--target", "tasks")
    lines = capsys.readouterr().out.splitlines()
    assert lines.index("  \\") < lines.index(r"  \Microsoft\WindowsBackup") < lines.index(r"  \Vendor")
    summary, = [line for line in lines if "subtree" in line]
    assert "2 scheduled tasks" in summary
    assert all("Inside" not in line and "Direct" not in line for line in lines)
    header = next(line for line in lines if line.strip().startswith("Name "))
    for name, state, enabled in [
        ("AtRoot", "running", "Yes"), ("Visible", "disabled", "No"),
        ("Longer task name", "running", "No"), ("Small", "ready", "Yes"),
    ]:
        row = next(line for line in lines if line.strip().startswith(name))
        assert row.index(state) == header.index("State")
        assert row.index(enabled) == header.index("Enabled")
    assert next(i for i, line in enumerate(lines) if "Longer task name" in line) < next(
        i for i, line in enumerate(lines) if "Small" in line)

    run_cli(monkeypatch, "--target", "tasks", "-V")
    output = capsys.readouterr().out
    assert "subtree" not in output and "Inside" in output and "Direct" in output
    assert r"\microsoft\WINDOWS\Nested" in output

    run_cli(monkeypatch, "--target", "tasks", "--format", "json")
    standard = capsys.readouterr().out
    run_cli(monkeypatch, "--target", "tasks", "-V", "--format", "json")
    assert capsys.readouterr().out == standard
    task_rows = json.loads(standard)["inventories"]["tasks"]["records"]
    assert [row["path"] for row in task_rows] == [task.path for task in records]
    assert all(list(row) == ["path", "state", "enabled"] for row in task_rows)


def test_task_columns_align_wide_and_combining_characters(collectors, monkeypatch, capsys):
    records = (models.ScheduledTask("\\更新中", "ready", True),
               models.ScheduledTask("\\Cafe\u0301", "running", False))
    collectors["collect_tasks"].return_value = models.MetadataInventory(records)
    run_cli(monkeypatch, "--target", "tasks")
    lines = capsys.readouterr().out.splitlines()
    assert "    Name    State    Enabled" in lines
    assert "    更新中  ready    Yes" in lines
    assert "    Cafe\u0301    running  No" in lines


def test_startup_text_blocks_preserve_json_schema(collectors, monkeypatch, capsys):
    base = r"Software\Microsoft\Windows\CurrentVersion"
    command = r'"%APP%\Office Suite\office.exe" --label "A | B"'
    entries = (
        models.StartupEntry("HKCU", base + r"\Run", "shared", "Office", command, "REG_EXPAND_SZ"),
        models.StartupEntry("HKLM", base + r"\RunOnce", "32-bit", "Installer", "setup.exe"),
    )
    collectors["collect_startup"].return_value = models.MetadataInventory(entries)
    run_cli(monkeypatch, "-T", "startup")
    lines = capsys.readouterr().out.splitlines()
    assert lines[lines.index("Startup entries (collected): 2") + 1:] == [
        r"  [1] Office (HKCU\Run)",
        f"    Command : {command}",
        "",
        r"  [2] Installer (HKLM\RunOnce)",
        "    Command : setup.exe",
    ]

    run_cli(monkeypatch, "-T", "startup", "-V")
    lines = capsys.readouterr().out.splitlines()
    assert lines[lines.index("Startup entries (collected): 2") + 1:] == [
        r"  [1] Office (HKCU\Run)",
        rf"    Key     : HKEY_CURRENT_USER\{base}\Run",
        "    View    : shared",
        "    Type    : REG_EXPAND_SZ",
        f"    Command : {command}",
        "",
        r"  [2] Installer (HKLM\RunOnce)",
        rf"    Key     : HKEY_LOCAL_MACHINE\{base}\RunOnce",
        "    View    : 32-bit",
        "    Type    : Unavailable",
        "    Command : setup.exe",
    ]

    run_cli(monkeypatch, "-T", "startup", "--format", "json")
    standard = capsys.readouterr().out
    run_cli(monkeypatch, "-T", "startup", "-V", "--format", "json")
    assert capsys.readouterr().out == standard
    startup_rows = json.loads(standard)["inventories"]["startup"]["records"]
    fields = ["hive", "key", "view", "name", "command"]
    assert startup_rows == [{field: getattr(entry, field) for field in fields} for entry in entries]
    assert all(list(row) == fields for row in startup_rows)


def test_metadata_partial_failures_preserve_other_results(collectors, monkeypatch, capsys):
    tasks = collectors["collect_tasks"].return_value.records
    collectors["collect_tasks"].return_value = models.MetadataInventory(tasks, ("denied folder",))
    collectors["collect_startup"].return_value = models.MetadataInventory(errors=("denied registry",))
    run_cli(monkeypatch, "--target", "all", "--format", "json")
    inventories = json.loads(capsys.readouterr().out)["inventories"]
    assert inventories["tasks"]["status"] == "partial"
    assert inventories["tasks"]["records"][0]["path"] == tasks[0].path
    assert inventories["tasks"]["error"] == "denied folder"
    assert inventories["startup"] == {"status": "unavailable", "error": "denied registry", "records": []}
    assert inventories["processes"]["status"] == "collected"
    run_cli(monkeypatch, "--target", "all")
    output = capsys.readouterr().out
    assert "Scheduled tasks (partial): 1" in output and "denied folder" in output
    assert "Startup entries (unavailable): 0" in output and "denied registry" in output
    assert "Collection errors:  6" in output


def test_json_distinguishes_unavailable_and_empty(collectors, monkeypatch, capsys):
    collectors["collect_services"].side_effect = models.EnumerationError("service enumeration failed")
    collectors["collect_processes"].return_value = ()
    run_cli(monkeypatch, "--target", "all", "--format", "json")
    inventories = json.loads(capsys.readouterr().out)["inventories"]
    assert inventories["services"] == {
        "status": "unavailable", "records": [], "error": "service enumeration failed"
    }
    assert inventories["processes"] == {"status": "collected", "records": [], "error": None}
    assert inventories["token"]["records"][0]["account_name"] == "ExampleUser"


@pytest.mark.parametrize("can_open", [False, True])
def test_json_token_inventory_distinguishes_open_and_query_failure(
    token_api, monkeypatch, capsys, can_open
):
    security, _, token_info = token_api
    denied = FakeWindowsError(5, "Access is denied")
    if can_open:
        token_info[security.TokenUser] = denied
    else:
        security.OpenProcessToken.side_effect = denied

    run_cli(monkeypatch, "--target", "all", "--format", "json")
    inventories = json.loads(capsys.readouterr().out)["inventories"]
    assert inventories["services"]["status"] == "collected"
    assert inventories["processes"]["status"] == "collected"
    token = inventories["token"]
    if can_open:
        assert token["status"] == "collected"
        assert token["error"] is None
        record, = token["records"]
        assert record["collection_errors"] == [r"TokenUser\5: Access is denied"]
        assert record["integrity_level"] == "Medium"
    else:
        assert token == {
            "status": "unavailable", "records": [], "error": r"OpenProcessToken\5: Access is denied",
        }


@pytest.mark.parametrize("report_format", ["text", "json"])
def test_report_file_matches_stdout(collectors, monkeypatch, capsys, tmp_path, report_format):
    collectors["collect_token_context"].return_value = models.Token(account_name="Zoë 東京")
    args = ("--target", "token", "--format", report_format)
    run_cli(monkeypatch, *args)
    expected = capsys.readouterr().out
    path = tmp_path / "previous report"
    path.write_text("previous report", encoding="utf-8")
    run_cli(monkeypatch, *args, "--output", str(path))
    assert capsys.readouterr().out == ""
    assert path.read_text(encoding="utf-8") == expected
    if report_format == "json":
        records = json.loads(expected)["inventories"]["token"]["records"]
        assert records[0]["account_name"] == "Zoë 東京"
    else:
        assert "Zoë 東京" in expected


def test_file_write_failure(collectors, monkeypatch, capsys, tmp_path):
    # Replacing an existing directory must fail even for an elevated account.
    destination = tmp_path / "directory"
    destination.mkdir()
    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, "--target", "token", "--output", str(destination))
    assert error.value.code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert str(destination) in captured.err
    assert list(tmp_path.iterdir()) == [destination]
