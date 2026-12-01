import runpy
import sys
from types import ModuleType
from unittest.mock import Mock

import pytest

from escalene import models


PROCESS_ERROR = "Run as account lookup: 5 | Access is denied."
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
    assert "Processes collected: 2" in output
    assert "Collection errors:  3" in output
    assert "Target:   ExampleService" in output
    assert PROCESS_PATH not in output
    assert "other.exe" not in output
    if verbose:
        assert f"[PID: 123] {PROCESS_ERROR}" in output
        assert "Token error" in output
        assert "Service error" in output
    else:
        assert PROCESS_ERROR not in output


def test_processes_verbose_prints_table_before_errors(collectors, monkeypatch, capsys):
    run_cli(monkeypatch, "--target", "processes", "-V")

    collectors["collect_processes"].assert_called_once_with()
    collectors["collect_token_context"].assert_not_called()
    collectors["collect_services"].assert_not_called()

    output = capsys.readouterr().out
    assert "Processes collected: 2" in output
    rows = output.splitlines()
    assert ["123", "example.exe", "Unavailable", PROCESS_PATH] in [
        row.split() for row in rows
    ]
    assert [
        "456", "other.exe", r"EXAMPLE\OtherUser", r"C:\Windows\other.exe"
    ] in [row.split() for row in rows]
    assert output.index(r"C:\Windows\other.exe") < output.index(
        f"[PID: 123] {PROCESS_ERROR}"
    )


@pytest.mark.parametrize("target", ["token", "services", "processes"])
def test_other_targets_keep_their_dispatch(collectors, monkeypatch, capsys, target):
    run_cli(monkeypatch, "--target", target)

    assert collectors["collect_token_context"].call_count == (target != "processes")
    assert collectors["collect_services"].call_count == (target == "services")
    assert collectors["collect_processes"].call_count == (target == "processes")
    output = capsys.readouterr().out
    assert ("Processes collected: 2" in output) == (target == "processes")
    assert PROCESS_PATH not in output
    assert PROCESS_ERROR not in output
