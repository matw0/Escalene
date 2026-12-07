import runpy
import sys
from types import ModuleType
from unittest.mock import Mock

import pytest

from escalene import models


PROCESS_ERROR = "Run as account lookup: 5 | Access is denied."
HIDDEN_PROCESS_ERROR = "OpenProcess: 5: Access is denied."
ENUMERATION_ERROR = "EnumProcesses: 5: Access is denied."
PROCESS_PATH = r"C:\Windows\example.exe"


@pytest.fixture
def collectors(monkeypatch):
    results = {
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
    for name, (module_name, result) in results.items():
        module = ModuleType(f"escalene.collectors.{module_name}")
        collector = Mock(return_value=result)
        setattr(module, name, collector)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        mocks[name] = collector
    return mocks


def run_cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["escalene", *args])
    runpy.run_module("escalene.main", run_name="__main__")


class FakeWindowsError(Exception):
    def __init__(self, code, message):
        super().__init__(code, message)
        self.winerror = code
        self.strerror = message


@pytest.fixture
def process_api(collectors, monkeypatch):
    win32 = ModuleType("win32")
    win32.win32process = ModuleType("win32process")
    win32.win32process.EnumProcesses = Mock(return_value=())
    win32.win32api = ModuleType("win32api")
    win32.win32api.OpenProcess = Mock()
    win32.win32security = ModuleType("win32security")
    pywintypes = ModuleType("pywintypes")
    pywintypes.error = FakeWindowsError
    monkeypatch.setitem(sys.modules, "win32", win32)
    monkeypatch.setitem(sys.modules, "win32con", ModuleType("win32con"))
    monkeypatch.setitem(sys.modules, "pywintypes", pywintypes)

    token_module = sys.modules["escalene.collectors.windows_token"]
    monkeypatch.setattr(token_module, "Get_Token_Information_TU", Mock(), raising=False)
    monkeypatch.setattr(token_module, "Look_Up_Account_SID", Mock(), raising=False)

    module_name = "escalene.collectors.windows_processes"
    with monkeypatch.context() as context:
        context.delitem(sys.modules, module_name)
        real_collector = runpy.run_module(module_name)["collect_processes"]
    collectors["collect_processes"].side_effect = real_collector
    return win32


@pytest.mark.parametrize("verbose", [False, True])
def test_all_reports_service_findings_after_process_enumeration_failure(
    collectors, process_api, monkeypatch, capsys, verbose
):
    process_api.win32process.EnumProcesses.side_effect = FakeWindowsError(
        5, "Access is denied."
    )

    run_cli(monkeypatch, "--target", "all", *(("-V",) if verbose else ()))

    for collector in collectors.values():
        collector.assert_called_once()
    process_api.win32process.EnumProcesses.assert_called_once_with()
    process_api.win32api.OpenProcess.assert_not_called()
    lines = capsys.readouterr().out.splitlines()
    assert "Account: ExampleUser" in lines
    assert "Services collected: 1" in lines
    assert "Findings:           1" in lines
    assert "Title:    Service Configuration allows modification" in lines
    assert "Target:   ExampleService" in lines
    assert "Process inventory: unavailable" in lines
    assert not any(line.startswith("Processes collected:") for line in lines)
    assert sum("EnumProcesses" in line for line in lines) == 1
    assert ENUMERATION_ERROR in [line.strip() for line in lines]
    assert "Collection errors:  3" in lines
    assert any("[Token] Token error" in line for line in lines) == verbose
    assert any(
        "[Service: ExampleService] Service error" in line for line in lines
    ) == verbose


def test_all_reports_successful_empty_process_inventory(
    process_api, monkeypatch, capsys
):
    run_cli(monkeypatch, "--target", "all", "-V")

    output = capsys.readouterr().out
    assert "Processes collected: 0" in output.splitlines()
    assert "Collection errors:  2" in output.splitlines()
    assert "Process inventory: unavailable" not in output
    assert "EnumProcesses" not in output
    process_api.win32process.EnumProcesses.assert_called_once_with()
    process_api.win32api.OpenProcess.assert_not_called()


def test_all_counts_inaccessible_pid_in_available_inventory(
    process_api, monkeypatch, capsys
):
    process_api.win32process.EnumProcesses.return_value = (400,)
    process_api.win32api.OpenProcess.side_effect = FakeWindowsError(
        5, "Access is denied."
    )

    run_cli(monkeypatch, "--target", "all", "-V")

    output = capsys.readouterr().out
    assert "Processes collected: 1" in output.splitlines()
    assert "Collection errors:  3" in output.splitlines()
    assert "Process inventory: unavailable" not in output
    assert "EnumProcesses" not in output
    assert output.count(f"[PID: 400] {HIDDEN_PROCESS_ERROR}") == 1


def test_processes_still_propagates_enumeration_error(process_api, monkeypatch):
    failure = FakeWindowsError(5, "Access is denied.")
    process_api.win32process.EnumProcesses.side_effect = failure

    with pytest.raises(FakeWindowsError) as caught:
        run_cli(monkeypatch, "--target", "processes", "-V")

    assert caught.value is failure


def test_all_propagates_unexpected_enumeration_error(process_api, monkeypatch):
    process_api.win32process.EnumProcesses.side_effect = RuntimeError("unexpected")

    with pytest.raises(RuntimeError, match="unexpected"):
        run_cli(monkeypatch, "--target", "all")


def test_all_does_not_treat_later_windows_error_as_enumeration_failure(
    process_api, monkeypatch
):
    process_api.win32process.EnumProcesses.return_value = (400,)
    process_api.win32process.GetModuleFileNameEx = Mock(return_value=PROCESS_PATH)
    sys.modules["win32con"].TOKEN_QUERY = 8
    process_api.win32security.OpenProcessToken = Mock(
        side_effect=FakeWindowsError(5, "Access is denied.")
    )
    failure = FakeWindowsError(6, "The handle is invalid.")
    process_api.win32api.CloseHandle = Mock(side_effect=failure)

    with pytest.raises(FakeWindowsError) as caught:
        run_cli(monkeypatch, "--target", "all")

    assert caught.value is failure


@pytest.mark.parametrize("verbose", [False, True])
def test_all_collects_processes_and_reports_summary(
    collectors, monkeypatch, capsys, verbose
):
    scan_result = Mock(wraps=models.ScanResult)
    monkeypatch.setattr(models, "ScanResult", scan_result)

    run_cli(monkeypatch, "--target", "all", *(("-V",) if verbose else ()))

    for collector in collectors.values():
        collector.assert_called_once()
    scan_result.assert_called_once()
    assert scan_result.call_args.kwargs["processes"] == (
        collectors["collect_processes"].return_value
    )

    output = capsys.readouterr().out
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

    collectors["collect_processes"].assert_called_once_with(
        recover_enumeration_failure=False
    )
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
