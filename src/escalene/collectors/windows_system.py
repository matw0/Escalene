import ctypes
from collections.abc import Callable
from ctypes import wintypes

from escalene.models import (
    InstallerPolicy,
    InstallerPolicyObservation,
    LsaProtectionObservation,
    LsaProtectionState,
    MetadataInventory,
    SystemInfo,
)


CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
INSTALLER_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\Installer"
INSTALLER_POLICY_NAME = "AlwaysInstallElevated"
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
LSA_VALUE_NAME = "RunAsPPL"
LSA_CONFIGURATION_STATES: dict[int, LsaProtectionState] = {
    0: "explicit_zero",
    1: "configured_with_uefi_lock",
    2: "configured_without_uefi_lock",
}
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MAX_DWORD = 0xFFFFFFFF
DWORD_BYTES = 4
ERROR_FILE_NOT_FOUND = 2
ERROR_MORE_DATA = 234
NATIVE_ARCHITECTURES = {
    0x014C: "x86",
    0x01C4: "ARM32",
    0x8664: "x64",
    0xAA64: "ARM64",
}


def _read_registry_value[T](
    key, name: str, expected_type: int, parse: Callable[[object], T | None],
    errors: list[str], *, fallback: str | None = None,
) -> T | None:
    import winreg

    try:
        value, kind = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        if fallback is not None:
            return _read_registry_value(key, fallback, expected_type, parse, errors)
        errors.append(f"{name}: registry value is missing")
        return None
    except OSError as error:
        errors.append(f"{name}: {error}")
        return None

    if kind != expected_type:
        errors.append(f"{name}: unexpected registry type {kind} (expected {expected_type})")
        return None

    parsed = parse(value)
    if parsed is None:
        errors.append(f"{name}: invalid registry value")
    return parsed


def _parse_string(value: object) -> str | None:
    if isinstance(value, str) and value.strip() and value.isprintable():
        return value
    return None


def _parse_build(value: object) -> int | None:
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 10:
        number = int(value)
        if number <= MAX_DWORD:
            return number
    return None


def _registry_query():
    query = ctypes.WinDLL("advapi32").RegQueryValueExW
    dword_pointer = ctypes.POINTER(wintypes.DWORD)
    query.argtypes = (
        wintypes.HKEY, wintypes.LPCWSTR, dword_pointer, dword_pointer,
        ctypes.POINTER(wintypes.BYTE), dword_pointer,
    )
    query.restype = wintypes.LONG
    return query


def _query_registry_dword(query, key, name: str, reg_dword: int) -> tuple[int, int | None, int | None, int | None]:
    # winreg converts a zero-byte REG_DWORD to 0. Check the raw byte count
    # from the same call before decoding a value.
    kind = wintypes.DWORD()
    size = wintypes.DWORD(DWORD_BYTES)
    data = (wintypes.BYTE * DWORD_BYTES)()
    status = query(int(key), name, None, ctypes.byref(kind), data, ctypes.byref(size))
    if status not in (0, ERROR_MORE_DATA):
        return status, None, None, None

    # ERROR_MORE_DATA supplies the required size, but the data buffer is undefined.
    value = None
    if status == 0 and kind.value == reg_dword and size.value == DWORD_BYTES:
        value = int.from_bytes(data, "little")
    return status, kind.value, size.value, value


def _read_revision(key, reg_dword: int, errors: list[str]) -> int | None:
    try:
        query = _registry_query()
    except AttributeError:
        errors.append("UBR: RegQueryValueExW is unavailable")
        return None
    except OSError as error:
        errors.append(f"UBR: cannot load RegQueryValueExW ({error})")
        return None

    try:
        status, kind, size, value = _query_registry_dword(query, key, "UBR", reg_dword)
    except OSError as error:
        errors.append(f"UBR: RegQueryValueExW failed ({error})")
        return None

    if status == ERROR_FILE_NOT_FOUND:
        errors.append("UBR: registry value is missing")
    elif status not in (0, ERROR_MORE_DATA):
        errors.append(f"UBR: RegQueryValueExW failed (Windows error {status})")
    elif kind != reg_dword:
        errors.append(f"UBR: unexpected registry type {kind} (expected {reg_dword})")
    elif value is None:
        errors.append(f"UBR: invalid REG_DWORD size {size} bytes (expected {DWORD_BYTES})")
    return value


def _read_version(errors: list[str]) -> tuple[str | None, str | None, int | None, int | None]:
    try:
        import winreg
    except ImportError:
        errors.append("Windows version: the Windows registry API is unavailable")
        return None, None, None, None

    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            CURRENT_VERSION_KEY,
            0,
            winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY,
        )
    except OSError as error:
        errors.append(f"Windows version (HKLM\\{CURRENT_VERSION_KEY}): {error}")
        return None, None, None, None

    with key:
        return (
            _read_registry_value(key, "EditionID", winreg.REG_SZ, _parse_string, errors),
            _read_registry_value(key, "DisplayVersion", winreg.REG_SZ, _parse_string, errors),
            _read_registry_value(
                key, "CurrentBuildNumber", winreg.REG_SZ, _parse_build, errors, fallback="CurrentBuild",
            ),
            _read_revision(key, winreg.REG_DWORD, errors),
        )


def _read_policy_observation(winreg, hive, source: str) -> InstallerPolicyObservation:
    # Both policy paths are shared across WOW64 registry views.
    try:
        key = winreg.OpenKey(hive, INSTALLER_POLICY_KEY, 0, winreg.KEY_QUERY_VALUE)
    except FileNotFoundError:
        return InstallerPolicyObservation("absent", source, diagnostic="Registry key is missing")
    except OSError as error:
        return InstallerPolicyObservation("unavailable", source, diagnostic=f"Cannot open registry key ({error})")

    try:
        with key:
            query = _registry_query()
            status, kind, size, value = _query_registry_dword(query, key, INSTALLER_POLICY_NAME, winreg.REG_DWORD)
    except AttributeError:
        return InstallerPolicyObservation("unavailable", source, diagnostic="RegQueryValueExW is unavailable")
    except OSError as error:
        return InstallerPolicyObservation("unavailable", source, diagnostic=f"Cannot query registry value ({error})")

    if status == ERROR_FILE_NOT_FOUND:
        return InstallerPolicyObservation("absent", source, diagnostic="Registry value is missing")
    if status not in (0, ERROR_MORE_DATA):
        return InstallerPolicyObservation(
            "unavailable", source, diagnostic=f"RegQueryValueExW failed (Windows error {status})",
        )
    if kind != winreg.REG_DWORD:
        diagnostic = "Unexpected registry type (expected REG_DWORD)"
    elif value is None:
        diagnostic = f"Invalid REG_DWORD size (expected {DWORD_BYTES} bytes)"
    elif value not in (0, 1):
        diagnostic = "Unexpected REG_DWORD value (expected 0 or 1)"
    else:
        return InstallerPolicyObservation("enabled" if value == 1 else "disabled", source, kind, size, value)
    return InstallerPolicyObservation("unexpected", source, kind, size, value, diagnostic)


def _read_installer_policy(errors: list[str]) -> InstallerPolicy:
    machine_source = fr"HKLM\{INSTALLER_POLICY_KEY}"
    user_source = fr"HKCU\{INSTALLER_POLICY_KEY}"
    try:
        import winreg
    except ImportError:
        diagnostic = "The Windows registry API is unavailable"
        policy = InstallerPolicy(
            InstallerPolicyObservation("unavailable", machine_source, diagnostic=diagnostic),
            InstallerPolicyObservation("unavailable", user_source, diagnostic=diagnostic),
        )
    else:
        policy = InstallerPolicy(
            _read_policy_observation(winreg, winreg.HKEY_LOCAL_MACHINE, machine_source),
            _read_policy_observation(winreg, winreg.HKEY_CURRENT_USER, user_source),
        )

    for observation in (policy.machine, policy.current_user):
        if observation.state == "unavailable":
            errors.append(f"{INSTALLER_POLICY_NAME} ({observation.source}): {observation.diagnostic}")
    return policy


def _read_lsa_protection() -> LsaProtectionObservation:
    source = fr"HKLM\{LSA_KEY}"
    try:
        import winreg
    except ImportError:
        return LsaProtectionObservation("unavailable", source, diagnostic="The Windows registry API is unavailable")

    # HKLM\SYSTEM is shared across WOW64 registry views.
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, LSA_KEY, 0, winreg.KEY_QUERY_VALUE)
    except FileNotFoundError:
        return LsaProtectionObservation("absent", source, diagnostic="Registry key is missing")
    except OSError as error:
        return LsaProtectionObservation("unavailable", source, diagnostic=f"Cannot open registry key ({error})")

    try:
        with key:
            query = _registry_query()
            status, kind, size, value = _query_registry_dword(query, key, LSA_VALUE_NAME, winreg.REG_DWORD)
    except AttributeError:
        return LsaProtectionObservation("unavailable", source, diagnostic="RegQueryValueExW is unavailable")
    except OSError as error:
        return LsaProtectionObservation("unavailable", source, diagnostic=f"Cannot query registry value ({error})")

    if status == ERROR_FILE_NOT_FOUND:
        return LsaProtectionObservation("absent", source, diagnostic="Registry value is missing")
    if status not in (0, ERROR_MORE_DATA):
        return LsaProtectionObservation(
            "unavailable", source, diagnostic=f"RegQueryValueExW failed (Windows error {status})",
        )
    if kind != winreg.REG_DWORD:
        diagnostic = "Unexpected registry type (expected REG_DWORD)"
    elif value is None:
        diagnostic = f"Invalid REG_DWORD size (expected {DWORD_BYTES} bytes)"
    else:
        state = LSA_CONFIGURATION_STATES.get(value)
        if state is not None:
            return LsaProtectionObservation(state, source, kind, size, value)
        diagnostic = "Unexpected REG_DWORD value (expected 0, 1 or 2)"
    return LsaProtectionObservation("unexpected", source, kind, size, value, diagnostic)


def _read_native_architecture(errors: list[str]) -> str | None:
    try:
        import pywintypes
        import win32api
    except ImportError:
        errors.append("Native architecture: pywin32 process APIs are unavailable")
        return None

    # pywin32 does not expose IsWow64Process2. The older GetNativeSystemInfo API
    # can report the emulated architecture on ARM64.
    try:
        is_wow64_process_2 = ctypes.WinDLL("kernel32", use_last_error=True).IsWow64Process2
    except AttributeError:
        errors.append("Native architecture: IsWow64Process2 is unavailable")
        return None
    except OSError as error:
        errors.append(f"Native architecture: cannot load IsWow64Process2 ({error})")
        return None

    is_wow64_process_2.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT),
    )
    is_wow64_process_2.restype = wintypes.BOOL
    process_machine = wintypes.USHORT()
    native_machine = wintypes.USHORT()
    try:
        process = win32api.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, win32api.GetCurrentProcessId(),
        )
    except pywintypes.error as error:
        errors.append(f"Native architecture: OpenProcess failed ({error})")
        return None

    try:
        try:
            success = is_wow64_process_2(
                int(process), ctypes.byref(process_machine), ctypes.byref(native_machine),
            )
        except OSError as error:
            errors.append(f"Native architecture: IsWow64Process2 failed ({error})")
            return None
        if not success:
            errors.append(f"Native architecture: IsWow64Process2 failed (Windows error {ctypes.get_last_error()})")
            return None
    finally:
        process.Close()

    architecture = NATIVE_ARCHITECTURES.get(native_machine.value)
    if architecture is None:
        errors.append(f"Native architecture: unrecognized machine code {native_machine.value:#06x}")
    return architecture


def collect_system() -> MetadataInventory[SystemInfo]:
    errors: list[str] = []
    edition, display_version, build_number, revision = _read_version(errors)
    architecture = _read_native_architecture(errors)
    policy = _read_installer_policy(errors)
    lsa_protection = _read_lsa_protection()
    if lsa_protection.state == "unavailable":
        errors.append(f"{LSA_VALUE_NAME} ({lsa_protection.source}): {lsa_protection.diagnostic}")
    has_os_info = any(value is not None for value in (edition, display_version, build_number, revision, architecture))
    has_policy_info = policy.machine.state != "unavailable" or policy.current_user.state != "unavailable"
    if not (has_os_info or has_policy_info or lsa_protection.state != "unavailable"):
        return MetadataInventory(errors=tuple(errors))
    record = SystemInfo(
        edition=edition,
        display_version=display_version,
        build_number=build_number,
        update_build_revision=revision,
        native_architecture=architecture,
        installer_policy=policy,
        lsa_protection=lsa_protection,
    )
    return MetadataInventory((record,), tuple(errors))
