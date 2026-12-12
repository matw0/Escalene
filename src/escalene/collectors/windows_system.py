import ctypes
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import astuple

from escalene.models import MetadataInventory, SystemInfo


CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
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


def _read_revision(key, reg_dword: int, errors: list[str]) -> int | None:
    # winreg converts a zero-byte REG_DWORD to 0, so use the byte count from
    # the same registry read that supplies the value.
    try:
        query = ctypes.WinDLL("advapi32").RegQueryValueExW
    except AttributeError:
        errors.append("UBR: RegQueryValueExW is unavailable")
        return None
    except OSError as error:
        errors.append(f"UBR: cannot load RegQueryValueExW ({error})")
        return None

    dword_pointer = ctypes.POINTER(wintypes.DWORD)
    query.argtypes = (
        wintypes.HKEY, wintypes.LPCWSTR, dword_pointer, dword_pointer,
        ctypes.POINTER(wintypes.BYTE), dword_pointer,
    )
    query.restype = wintypes.LONG
    kind = wintypes.DWORD()
    size = wintypes.DWORD(DWORD_BYTES)
    data = (wintypes.BYTE * DWORD_BYTES)()
    try:
        status = query(int(key), "UBR", None, ctypes.byref(kind), data, ctypes.byref(size))
    except OSError as error:
        errors.append(f"UBR: RegQueryValueExW failed ({error})")
        return None

    if status == ERROR_FILE_NOT_FOUND:
        errors.append("UBR: registry value is missing")
    elif status not in (0, ERROR_MORE_DATA):
        errors.append(f"UBR: RegQueryValueExW failed (Windows error {status})")
    elif kind.value != reg_dword:
        errors.append(f"UBR: unexpected registry type {kind.value} (expected {reg_dword})")
    elif status == ERROR_MORE_DATA or size.value != DWORD_BYTES:
        errors.append(f"UBR: invalid REG_DWORD size {size.value} bytes (expected {DWORD_BYTES})")
    else:
        return int.from_bytes(data, "little")
    return None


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
    record = SystemInfo(
        edition=edition,
        display_version=display_version,
        build_number=build_number,
        update_build_revision=revision,
        native_architecture=_read_native_architecture(errors),
    )
    records = (record,) if any(value is not None for value in astuple(record)) else ()
    return MetadataInventory(records, tuple(errors))
