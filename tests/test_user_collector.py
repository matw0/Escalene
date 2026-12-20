import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from escalene.collectors.windows_users import collect_local_users, collect_user_sessions
from escalene.models import LocalUser, UserSession


class WinError(Exception):
    pass


@pytest.fixture
def windows(monkeypatch):
    api = SimpleNamespace(GetVersionEx=Mock(return_value=(0,) * 8 + (1, 0)), GetComputerName=Mock(return_value="PC"))
    net = SimpleNamespace(NetUserEnum=Mock(return_value=([], 0, 0)))
    constants = SimpleNamespace(FILTER_NORMAL_ACCOUNT=2, UF_ACCOUNTDISABLE=2)
    identity = Mock()
    identity.GetSubAuthorityCount.return_value = 4
    identity.GetSubAuthority.return_value = 1001
    security = SimpleNamespace(
        LookupAccountName=Mock(return_value=(identity, "PC", 1)), SidTypeUser=1,
        ConvertSidToStringSid=Mock(return_value="S-1-5-21-1001"),
    )
    ts = SimpleNamespace(
        WTS_CURRENT_SERVER_HANDLE=0, WTSUserName=5, WTSDomainName=7, WTSClientProtocolType=16,
        WTSEnumerateSessions=Mock(return_value=[]), WTSQuerySessionInformation=Mock(),
    )
    for name, module in (
        ("win32api", api), ("win32net", net), ("win32netcon", constants),
        ("win32security", security), ("win32ts", ts), ("pywintypes", SimpleNamespace(error=WinError)),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    return SimpleNamespace(api=api, net=net, security=security, ts=ts, identity=identity)


def test_local_accounts_pagination_and_disabled_flag(windows):
    windows.net.NetUserEnum.side_effect = [
        ([{"name": "User", "flags": 512, "user_id": 1001}], 2, 5),
        ([{"name": "Disabled", "flags": 514, "user_id": 1002}], 1, 0),
    ]
    windows.identity.GetSubAuthority.side_effect = [1001, 1002]
    windows.security.ConvertSidToStringSid.side_effect = ["S-1-5-21-1001", "S-1-5-21-1002"]
    result = collect_local_users()
    assert result.status == "collected"
    assert result.records == (LocalUser("User", "S-1-5-21-1001", True), LocalUser("Disabled", "S-1-5-21-1002", False))
    assert windows.net.NetUserEnum.call_args_list == [call(None, 20, 2, 0), call(None, 20, 2, 5)]
    assert windows.security.LookupAccountName.call_args_list == [call(None, r"PC\User"), call(None, r"PC\Disabled")]
    assert windows.identity.GetSubAuthority.call_args_list == [call(3), call(3)]


@pytest.mark.parametrize("product_type", [2, 0, 99])
def test_account_scope_guard(windows, product_type):
    windows.api.GetVersionEx.return_value = (0,) * 8 + (product_type, 0)
    result = collect_local_users()
    assert result.status == "unavailable"
    assert "domain scope" in result.errors[0]
    windows.net.NetUserEnum.assert_not_called()
    windows.security.LookupAccountName.assert_not_called()
    assert collect_user_sessions().status == "collected"


def test_account_scope_query_failure(windows):
    windows.api.GetVersionEx.side_effect = WinError(5, "GetVersionEx", "Access denied")
    result = collect_local_users()
    assert result.status == "unavailable"
    assert "GetVersionEx" in result.errors[0]
    windows.net.NetUserEnum.assert_not_called()


@pytest.mark.parametrize("prior_success", [False, True])
def test_account_enum_failure_preserves_observed_pages(windows, prior_success):
    first = ([{"name": "User", "flags": 512, "user_id": 1001}], 2, 5)
    denied = WinError(5, "NetUserEnum", "Access denied")
    windows.net.NetUserEnum.side_effect = ([first] if prior_success else []) + [denied]
    result = collect_local_users()
    assert result.status == ("partial" if prior_success else "unavailable")
    assert len(result.records) == int(prior_success)
    assert "NetUserEnum" in result.errors[0]


@pytest.mark.parametrize("issue", ["denied", "wrong domain", "wrong type", "wrong rid", "convert", "computer"])
def test_local_account_sid_failure_preserves_other_fields(windows, issue):
    windows.net.NetUserEnum.return_value = ([{"name": "User", "flags": 514, "user_id": 1001}], 1, 0)
    denied = WinError(5, "query", "Access denied")
    if issue == "denied":
        windows.security.LookupAccountName.side_effect = denied
    elif issue == "wrong domain":
        windows.security.LookupAccountName.return_value = (windows.identity, "DOMAIN", 1)
    elif issue == "wrong type":
        windows.security.LookupAccountName.return_value = (windows.identity, "PC", 2)
    elif issue == "wrong rid":
        windows.identity.GetSubAuthority.return_value = 1002
    elif issue == "convert":
        windows.security.ConvertSidToStringSid.side_effect = denied
    elif issue == "computer":
        windows.api.GetComputerName.side_effect = denied
    result = collect_local_users()
    assert result.status == "partial"
    assert result.records == (LocalUser("User", None, False),)
    assert len(result.errors) == 1
    if issue == "computer":
        windows.security.LookupAccountName.assert_not_called()


def test_empty_accounts_and_member_server(windows):
    windows.api.GetVersionEx.return_value = (0,) * 8 + (3, 0)
    result = collect_local_users()
    assert result.status == "collected"
    assert result.records == ()
    assert result.source_read


def test_repeated_account_resume_is_bounded(windows):
    windows.net.NetUserEnum.return_value = ([], 1, 5)
    result = collect_local_users()
    assert result.status == "partial"
    assert "repeated continuation handle" in result.errors[0]
    assert windows.net.NetUserEnum.call_count == 2


def test_session_states_protocols_and_empty_user(windows):
    windows.ts.WTSEnumerateSessions.return_value = [
        {"SessionId": 0, "State": 4}, {"SessionId": 1, "State": 0},
        {"SessionId": 2, "State": 4}, {"SessionId": 3, "State": 42},
    ]
    windows.ts.WTSQuerySessionInformation.side_effect = [
        "", "User", "PC", 0, "User", "DOMAIN", 2, "Other", "", 3,
    ]
    result = collect_user_sessions()
    assert result.status == "collected"
    assert result.records == (
        UserSession(1, "User", "PC", "active", "console"),
        UserSession(2, "User", "DOMAIN", "disconnected", "rdp"),
        UserSession(3, "Other", None, "unknown (42)", "unknown (3)"),
    )
    windows.ts.WTSEnumerateSessions.assert_called_once_with(0)
    assert windows.ts.WTSQuerySessionInformation.call_args_list == [call(0, 0, 5)] + [
        call(0, session_id, field) for session_id in (1, 2, 3) for field in (5, 7, 16)
    ]


@pytest.mark.parametrize("denied", [False, True])
def test_session_empty_or_failed_enum(windows, denied):
    if denied:
        windows.ts.WTSEnumerateSessions.side_effect = WinError(5, "WTSEnumerateSessions", "Access denied")
    result = collect_user_sessions()
    assert result.status == ("unavailable" if denied else "collected")
    assert not result.records
    assert bool(result.errors) == denied
    windows.ts.WTSQuerySessionInformation.assert_not_called()


def test_session_queries_fail_independently(windows):
    windows.ts.WTSEnumerateSessions.return_value = [{"SessionId": 1, "State": 0}, {"SessionId": 2, "State": 4}]
    denied = WinError(5, "WTSQuerySessionInformation", "Access denied")
    windows.ts.WTSQuerySessionInformation.side_effect = [denied, "DOMAIN", 2, "Other", denied, denied]
    result = collect_user_sessions()
    assert result.status == "partial"
    assert result.records == (UserSession(1, None, "DOMAIN", "active", "rdp"), UserSession(2, "Other", None, "disconnected", None))
    assert len(result.errors) == 3
    assert "(1, user name)" in result.errors[0]
    assert "(2, domain)" in result.errors[1]
    assert "(2, client protocol)" in result.errors[2]
