## Run on Windows

From the repository root in PowerShell, create a virtual environment with
Python 3.12 or later, activate it, and install Escalene in editable mode.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

Either command runs the combined scan. The `-V` flag shows detailed collection errors.

```powershell
escalene --target all -V
python -m escalene.main --target all -V
```

## Reports

Escalene inventories system information, the current token, services, running processes, scheduled tasks, startup registry entries, local users, and user sessions
using read-only queries. Its service permission check asks Windows whether
the current token can obtain `SERVICE_CHANGE_CONFIG` access and closes the
handle without changing the service configuration.
Use `--target system`, `token`, `services`, `processes`, `tasks`, `startup`, or `users` to select an inventory.
Text is the default format. To pipe JSON into PowerShell or save a UTF-8 report:

```powershell
escalene --target all --format json | ConvertFrom-Json
escalene --target all --format json --output report.json
escalene --target processes -V --output processes.txt
escalene --target tasks
escalene --target startup --format json
escalene --target users -V
```

Schema version 1 contains `schema_version`, `target`, `inventories`, and
`findings`. Each inventory has a `status` of `collected`, `partial`, `unavailable`, or
`not_requested`, a `records` array, and an `error` string when enumeration
failed. A collected inventory may be empty. Individual records include their
collection errors. Service analysis also collects token context.

The token summary reports whether the current process token is elevated, its
elevation type (`Default`, `Full`, or `Limited`), and its integrity level. An
unrecognized elevation type appears as `Unknown (<value>)`. JSON includes these
fields as `is_elevated`, `elevation_type`, and `integrity_level`. If one query
fails, its JSON field is `null` and the report records a collection error.

`--target token -V` and `--target token --format json` also query the current
token's groups. Each row reports the SID, resolved account name when available,
raw attribute mask, and decoded `SE_GROUP_*` flags. A SID remains visible when
Windows cannot map it to an account name. In JSON, `groups` is `[]` for a
successful query with zero groups and `null` if group collection is unavailable
or was skipped. Group query and unexpected lookup failures appear in
`collection_errors`.

Both commands list the current token's privileges and report whether each is
enabled. Known privileges include a static English description. A privilege
with no description still appears in the report, with `description: null` in
JSON. The JSON `privileges` field is `[]` for a successful query with zero
privileges and `null` if collection is unavailable or was skipped.
[Microsoft Windows privilege constants](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants)

Progress messages go to stderr. With `--output`, the report goes to the
specified file, replacing it after rendering succeeds. A file-write error
produces a diagnostic on stderr and a nonzero exit code.

## Local users and sessions

`--target users` inventories local Windows user accounts and interactive sessions.
`--target all` also includes both inventories. The account collector uses
`NetUserEnum` and machine-qualified SID lookups. It reports account names and
enabled/disabled flags. The verbose report adds SIDs when available. Domain
controllers and unknown product types are excluded from account enumeration
because their account database may contain domain users.

The session collector uses Windows Terminal Services queries on the local host.
It reports session IDs, user names, domains and session states such as active or
disconnected. `-V` also reports the Windows-reported connection protocol, such as
console or RDP. An active state describes a Windows session and does not establish
whether a person is present. A session whose user-name query succeeds with an
empty string is excluded. Failed queries preserve the session with unavailable
fields where possible. Windows session-query permissions can limit visibility.

Schema v1 adds separate `inventories.users` and `inventories.sessions` envelopes.
An empty successful inventory is `collected`, and failure of either collector
does not discard results from the other. Missing SIDs or session fields are
represented by `null` and collection errors are reported. The collectors use
read-only local Win32 queries with pywin32, including its native buffer cleanup.

## Windows system information

The `system` target reports the Windows edition, display version, OS build
number, Update Build Revision (UBR), and native OS architecture. It runs
read-only registry and process queries and is included in `--target all`.

```powershell
escalene --target system
escalene --target system -V
escalene --target system --format json
escalene --target system --format json --output system.json
```

Verbose text shows collection sources and field-specific diagnostics. Schema v1
JSON reports the fields under `inventories.system`. A partial result preserves
the available fields and uses `null` for missing fields. A reported UBR of `0`
is a valid value. If every field is unavailable, the inventory has an
`unavailable` status and an empty `records` array.

The Windows Installer policy section reports the machine and current user's
`AlwaysInstallElevated` configuration independently. It only queries the two
Installer policy keys and runs without elevation. `Enabled` and `Disabled`
represent four-byte DWORD values of 1 and 0. `Absent` means the key or value is
missing. `Unexpected` indicates a different type, length, or value. `Unavailable`
indicates a query failure, such as access denial.

Verbose text and the schema v1 `installer_policy` object show the source and
available evidence for each scope. The report includes numeric values for
well-formed DWORDs and exposes type and byte length for other data. The user
scope is the account running Escalene, and each scope is read separately.
The report describes registry configuration only.

Older Windows releases may lack `DisplayVersion` or the `IsWow64Process2`
architecture query. Escalene uses the native architecture reported by Windows
and marks the field unavailable when the query cannot confirm it.
[Windows architecture query documentation](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2)

### LSA protection configuration

The system inventory queries the machine's `RunAsPPL` registry value in
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa` with read-only access. It runs
without elevation.

| Registry observation | Configuration meaning |
| --- | --- |
| Four-byte DWORD 0 | Explicit zero configuration |
| Four-byte DWORD 1 | Configured with UEFI lock |
| Four-byte DWORD 2 | Configured without UEFI lock, where supported |
| Missing key or value | Absent |
| Unsupported type, byte length, or DWORD value | Unexpected |
| Query failure | Unavailable |

These states describe the registry configuration. Windows may enable protection
automatically, and a previously set UEFI lock may persist after the registry
value changes. Microsoft documents enforcement of value 2 on Windows 11
version 22H2 and later. Actual LSASS runtime protection remains unassessed.
[Microsoft LSA protection documentation](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)

Verbose text and the schema v1 `lsa_protection` object show the source, available
type and length, observed DWORD, and diagnostic. A RunAsPPL query failure
preserves any collected OS and Windows Installer policy evidence.

## Scheduled tasks and startup metadata

`tasks` traverses accessible folders in the local Task Scheduler, including
hidden tasks, and reports each task's path, state, and enabled flag.
`startup` lists string values from the current user and local machine
`Software\Microsoft\Windows\CurrentVersion\Run` and `RunOnce` keys. Each record
includes the hive, key, registry view, value name, and command as stored.
Environment variables in commands are preserved. On 64-bit Windows, the
collector reads both machine views and reads the shared user keys once.

Both inventories are included in `--target all`. The task text report groups
tasks by folder and summarizes the `\Microsoft\Windows` subtree with a count.
Use `--target tasks -V` to expand it. Startup text lists a short source such as
`HKCU\Run`, the value name, and its command. Use `--target startup -V` to
include the full key, registry view, and value type. Combined text shows both
inventories in detail with `--target all -V`. Inaccessible folders or keys produce diagnostics. A `partial`
inventory preserves results from accessible sources. Missing startup keys
count as empty sources.
