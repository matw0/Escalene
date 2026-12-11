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

Escalene inventories the current token, Windows services, and running processes
using read-only queries. Its service permission check asks Windows whether
the current token can obtain `SERVICE_CHANGE_CONFIG` access and closes the
handle without changing the service configuration.
Use `--target token`, `services`, or `processes` to select an inventory.
Text is the default format. To pipe JSON into PowerShell or save a UTF-8 report:

```powershell
escalene --target all --format json | ConvertFrom-Json
escalene --target all --format json --output report.json
escalene --target processes -V --output processes.txt
```

Schema version 1 contains `schema_version`, `target`, `inventories`, and
`findings`. Each inventory has a `status` of `collected`, `unavailable`, or
`not_requested`, a `records` array, and an `error` string when enumeration
failed. A collected inventory may be empty. Individual records include their
collection errors. Service analysis also collects token context. Use
`--target token -V` to include the token privilege inventory.

Progress messages go to stderr. With `--output`, the report goes to the
specified file, replacing it after rendering succeeds. A file-write error
produces a diagnostic on stderr and a nonzero exit code.
