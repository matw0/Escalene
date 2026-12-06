import runpy
import sys
from types import ModuleType
from unittest.mock import Mock

import pytest

from escalene import models


PROCESS_ERROR = "Run as account lookup: 5 | Access is denied."
HIDDEN_PROCESS_ERROR = "OpenProcess: 5: Access is denied."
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
    collector.assert_called_once_with()
    collectors["collect_services"].assert_not_called()
    collectors["collect_processes"].assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ("--target", "token"),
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
    if args == ("--target", "token"):
        assert "Collection errors: 1" in output
        assert "[Token] Token error" not in output
