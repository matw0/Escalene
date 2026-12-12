import platform

from escalene.models import MetadataInventory, StartupEntry


RUN_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
)


def collect_startup() -> MetadataInventory[StartupEntry]:
    import winreg

    sources = [("HKCU", winreg.HKEY_CURRENT_USER, "shared", 0)]
    if platform.machine().endswith("64"):
        sources.extend([
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, "64-bit", winreg.KEY_WOW64_64KEY),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, "32-bit", winreg.KEY_WOW64_32KEY),
        ])
    else:
        sources.append(("HKLM", winreg.HKEY_LOCAL_MACHINE, "32-bit", 0))
    records = []
    errors = []
    source_read = False
    for hive, root, view, flag in sources:
        for path in RUN_KEYS:
            source = f"{hive}\\{path} ({view})"
            try:
                key = winreg.OpenKey(root, path, 0, winreg.KEY_QUERY_VALUE | flag)
            except FileNotFoundError:
                source_read = True
                continue
            except OSError as error:
                errors.append(f"{source}: {error}")
                continue
            with key:
                index = 0
                while True:
                    try:
                        name, command, kind = winreg.EnumValue(key, index)
                    except OSError as error:
                        if error.winerror == 259:  # ERROR_NO_MORE_ITEMS
                            source_read = True
                        else:
                            errors.append(f"{source} value {index}: {error}")
                        break
                    if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                        value_type = "REG_SZ" if kind == winreg.REG_SZ else "REG_EXPAND_SZ"
                        records.append(StartupEntry(hive, path, view, name, command, value_type))
                    else:
                        errors.append(f"{source} value {name!r}: unsupported registry type {kind}")
                    index += 1
    return MetadataInventory(tuple(records), tuple(errors), source_read)
