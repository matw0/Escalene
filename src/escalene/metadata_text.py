from pathlib import PureWindowsPath
from typing import TextIO
from unicodedata import category, east_asian_width

from escalene.models import (
    InstallerPolicy,
    LocalUser,
    LsaProtectionObservation,
    MetadataInventory,
    ScheduledTask,
    StartupEntry,
    SystemInfo,
    UserSession,
)


def _name_width(name: str) -> int:
    # Windows task names can contain wide characters and combining marks.
    return sum(2 if east_asian_width(char) in ("W", "F") else 1
               for char in name if category(char) not in ("Mn", "Me", "Cf"))


def print_task_groups(tasks: tuple[ScheduledTask, ...], verbose: bool, stream: TextIO) -> None:
    windows_folder = PureWindowsPath(r"\Microsoft\Windows")
    groups: dict[PureWindowsPath, list[tuple[str, str, str]]] = {}
    collapsed = 0
    for task in sorted(tasks, key=lambda task: (task.path.casefold(), task.path)):
        path = PureWindowsPath(task.path)
        if not verbose and path.parent.is_relative_to(windows_folder):
            collapsed += 1
            continue
        groups.setdefault(path.parent, []).append((path.name, task.state, "Yes" if task.enabled else "No"))

    name_width = len("Name")
    state_width = len("State")
    for rows in groups.values():
        for name, state, _ in rows:
            name_width = max(name_width, _name_width(name))
            state_width = max(state_width, len(state))
    for folder, rows in sorted(groups.items()):
        print(f"\n  {folder}", file=stream)
        print(f"    {'Name':<{name_width}}  {'State':<{state_width}}  Enabled", file=stream)
        for name, state, enabled in rows:
            padding = " " * (name_width - _name_width(name))
            print(f"    {name}{padding}  {state:<{state_width}}  {enabled}", file=stream)
    if collapsed:
        print(f"\n  {windows_folder} subtree: {collapsed} scheduled "
              f"{'task' if collapsed == 1 else 'tasks'} (use -V to expand)", file=stream)


def print_startup_entries(entries: tuple[StartupEntry, ...], verbose: bool, stream: TextIO) -> None:
    for index, entry in enumerate(entries, start=1):
        if index > 1:
            print(file=stream)
        source = f"{entry.hive}\\{PureWindowsPath(entry.key).name}"
        print(f"  [{index}] {entry.name} ({source})", file=stream)
        if verbose:
            hive = {"HKCU": "HKEY_CURRENT_USER", "HKLM": "HKEY_LOCAL_MACHINE"}.get(entry.hive, entry.hive)
            print(f"    Key     : {hive}\\{entry.key}", file=stream)
            print(f"    View    : {entry.view}", file=stream)
            print(f"    Type    : {entry.value_type or 'Unavailable'}", file=stream)
        print(f"    Command : {entry.command}", file=stream)


def print_local_users(users: tuple[LocalUser, ...], verbose: bool, stream: TextIO) -> None:
    for user in sorted(users, key=lambda user: (user.username.casefold(), user.username)):
        state = "Enabled" if user.enabled else "Disabled"
        print(f"  {user.username}: {state}", file=stream)
        if verbose:
            print(f"    SID: {user.sid or 'Unavailable'}", file=stream)


def print_user_sessions(sessions: tuple[UserSession, ...], verbose: bool, stream: TextIO) -> None:
    for session in sorted(sessions, key=lambda session: session.session_id):
        name = session.username or "User unavailable"
        if session.domain:
            name = f"{session.domain}\\{name}"
        print(f"  Session {session.session_id}: {name} ({session.state})", file=stream)
        if verbose:
            print(f"    Connection: {session.connection or 'Unavailable'}", file=stream)


def _print_installer_policy(policy: InstallerPolicy | None, verbose: bool, stream: TextIO) -> None:
    print("\nWindows Installer policy", file=stream)
    scopes = (("Machine", policy.machine if policy else None), ("User", policy.current_user if policy else None))
    for scope, observation in scopes:
        state = observation.state.capitalize() if observation else "Unavailable"
        print(f"  AlwaysInstallElevated ({scope}): {state}", file=stream)
        if not verbose or observation is None:
            continue

        print(f"    Source: {observation.source}", file=stream)
        if observation.registry_type is not None:
            registry_type = "REG_DWORD (4)" if observation.registry_type == 4 else observation.registry_type
            print(f"    Registry type: {registry_type}", file=stream)
        if observation.byte_length is not None:
            print(f"    Byte length: {observation.byte_length}", file=stream)
        if observation.value is not None:
            print(f"    Value: {observation.value}", file=stream)
        # Unavailable observations already have a scope-specific inventory diagnostic.
        if observation.state != "unavailable" and observation.diagnostic:
            print(f"    {observation.diagnostic}", file=stream)


def _print_lsa_protection(observation: LsaProtectionObservation | None, verbose: bool, stream: TextIO) -> None:
    states = {
        "explicit_zero": "Explicit zero configuration",
        "configured_with_uefi_lock": "Configured with UEFI lock",
        "configured_without_uefi_lock": "Configured without UEFI lock (where supported)",
        "absent": "Absent",
        "unexpected": "Unexpected",
        "unavailable": "Unavailable",
    }
    print("\nLSA protection configuration", file=stream)
    state = states[observation.state] if observation is not None else "Unavailable"
    print(f"  RunAsPPL: {state}", file=stream)
    if not verbose:
        return

    if observation is not None:
        print(f"    Source: {observation.source}", file=stream)
        if observation.registry_type is not None:
            registry_type = "REG_DWORD (4)" if observation.registry_type == 4 else observation.registry_type
            print(f"    Registry type: {registry_type}", file=stream)
        if observation.byte_length is not None:
            print(f"    Byte length: {observation.byte_length}", file=stream)
        if observation.value is not None:
            print(f"    Value: {observation.value}", file=stream)
        # Query failures already appear in the inventory diagnostics.
        if observation.state != "unavailable" and observation.diagnostic:
            print(f"    {observation.diagnostic}", file=stream)
    print("    Runtime LSASS protection: Unassessed", file=stream)


def print_system_info(result: MetadataInventory[SystemInfo], verbose: bool, stream: TextIO) -> None:
    print(f"Windows system ({result.status})", file=stream)
    record = result.records[0] if result.records else SystemInfo()
    fields = (
        ("Edition", record.edition),
        ("Display version", record.display_version),
        ("OS build number", record.build_number),
        ("Update Build Revision", record.update_build_revision),
        ("Native OS architecture", record.native_architecture),
    )
    for label, value in fields:
        print(f"  {label}: {value if value is not None else 'Unavailable'}", file=stream)

    if verbose:
        print(r"  Version source: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion (native view)", file=stream)
        print("  Architecture source: IsWow64Process2", file=stream)
        for error in result.errors:
            print(f"  {error}", file=stream)

    _print_installer_policy(record.installer_policy, verbose, stream)
    _print_lsa_protection(record.lsa_protection, verbose, stream)
