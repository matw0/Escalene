from escalene.collectors.windows_services import collect_services
from escalene.collectors.windows_token import collect_token_context
from escalene.analyzers.windows_services import analyze_services
from escalene.collectors.windows_processes import collect_processes
from escalene.collectors.windows_tasks import collect_tasks
from escalene.collectors.windows_startup import collect_startup
from escalene.collectors.windows_system import collect_system
from escalene.collectors.windows_users import collect_local_users, collect_user_sessions
from escalene.models import EnumerationError, MetadataInventory, Process, ScanResult, StartupEntry, TokenGroup
from escalene.metadata_text import (
    print_local_users, print_startup_entries, print_system_info, print_task_groups,
    print_user_sessions,
)
import sys
import threading
from contextlib import contextmanager
from itertools import cycle
import argparse
import json
from dataclasses import asdict
from functools import partial
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TextIO


BANNER = r"""
 ______   ______   ______   ________   __       ______   ___   __    ______      
/_____/\ /_____/\ /_____/\ /_______/\ /_/\     /_____/\ /__/\ /__/\ /_____/\     
\::::_\/_\::::_\/_\:::__\/ \::: _  \ \\:\ \    \::::_\/_\::\_\\  \ \\::::_\/_    
 \:\/___/\\:\/___/\\:\ \  __\::(_)  \ \\:\ \    \:\/___/\\:. `-\  \ \\:\/___/\   
  \::___\/_\_::._\:\\:\ \/_/\\:: __  \ \\:\ \____\::___\/_\:. _    \ \\::___\/_  
   \:\____/\ /____\:\\:\_\ \ \\:.\ \  \ \\:\/___/\\:\____/\\. \`-\  \ \\:\____/\ 
    \_____\/ \_____\/ \_____\/ \__\/\__\/ \_____\/ \_____\/ \__\/ \__\/ \_____\/ 


                                                 ________
                                                |\       \
                                                |  \       \ 
                                         _______|    \       \ 
                                        |\      \     +-------+
                                        |  \      \   |       |
                                 _______|    \      \ |       |
                                 |\      \     +-----+        |
                                 |  \      \   |              |
                          _______|    \      \ |              |
                          |\      \     +-----+               |
                          |  \      \   |                     |
                          |    \      \ |                     |
                           \     +-----+                      |
                             \   |  https://github.com/matw0  |
                               \ |        by matw0            |
                                +-----------------------------+
    
"""
def animate_loading(message: str, stop_event: threading.Event) -> None:
    for frame in cycle("|/-\\"):
        if stop_event.is_set():
            break

        sys.stderr.write(f"\r[{frame}] {message}")
        sys.stderr.flush()
        stop_event.wait(0.1)

@contextmanager
def spinner(message: str):
    stop_event = threading.Event()

    spinner_thread = threading.Thread(
        target=animate_loading,
        args=(message, stop_event),
        daemon=True,
    )

    spinner_thread.start()

    try:
        yield
    except Exception:
        stop_event.set()
        spinner_thread.join()
        sys.stderr.write(f"\r[!] {message} failed.\n")
        sys.stderr.flush()
        raise
    else:
        stop_event.set()
        spinner_thread.join()
        sys.stderr.write(f"\r[*] {message} complete.\n")
        sys.stderr.flush()


def print_process_errors(processes: tuple[Process, ...], stream: TextIO) -> None:
    for process in processes:
        for error in process.collection_errors:
            print(f"  [PID: {process.PID}] {error}", file=stream)


def print_token_groups(groups: tuple[TokenGroup, ...] | None, stream: TextIO) -> None:
    line = partial(print, file=stream)
    line("Groups:")
    if groups is None:
        line("  Group inventory unavailable")
    elif not groups:
        line("  No groups present")
    else:
        for group in groups:
            label = group.account_name or group.sid or "Unavailable"
            if group.account_name and group.sid:
                label = f"{group.account_name} ({group.sid})"
            flags = ", ".join(group.flags) or "No known flags"
            line(f"  {label} [{group.attributes:#010x}] {flags}")


def collect_scan(args: argparse.Namespace) -> ScanResult:
    token = None
    run_services = args.target in ("all", "services")
    run_processes = args.target in ("all", "processes")
    detailed_token = args.target == "token" and (args.verbose or getattr(args, "format", "text") == "json")
    services = ()
    processes = ()
    tasks = None
    startup = None
    system = None
    users = None
    sessions = None
    process_enumeration_error = None
    service_enumeration_error = None

    if args.target == "services":
        message = "Collecting data for the service audit"
    elif args.target == "token":
        message = "Collecting token information"
    elif args.target == "processes":
        message = "Collecting current processes information"
    elif args.target == "tasks":
        message = "Collecting scheduled task metadata"
    elif args.target == "startup":
        message = "Collecting startup registry entries"
    elif args.target == "system":
        message = "Collecting Windows system information"
    elif args.target == "users":
        message = "Collecting local accounts and user sessions"
    else:
        message = "Collecting all local inventories"

    with spinner(message):
        if detailed_token:
            token = collect_token_context(include_privileges=True, include_groups=True)
        elif args.target in ("token", "services", "all"):
            token = collect_token_context()

        if run_services:
            try:
                services = collect_services()
            except EnumerationError as error:
                service_enumeration_error = str(error)

        if run_processes:
            try:
                processes = collect_processes()
            except EnumerationError as error:
                process_enumeration_error = str(error)

        if args.target in ("all", "tasks"):
            tasks = collect_tasks()
        if args.target in ("all", "startup"):
            startup = collect_startup()
        if args.target in ("all", "system"):
            system = collect_system()
        if args.target in ("all", "users"):
            users = collect_local_users()
            sessions = collect_user_sessions()

    findings = analyze_services(services, token) if run_services and service_enumeration_error is None else ()
    return ScanResult(
        token=token, services=services, findings=findings, processes=processes,
        process_enumeration_error=process_enumeration_error,
        service_enumeration_error=service_enumeration_error,
        tasks=tasks, startup=startup, system=system, users=users, sessions=sessions,
    )


def render_text(scan: ScanResult, args: argparse.Namespace, stream: TextIO) -> None:
    line = partial(print, file=stream)
    line(BANNER)
    token = scan.token
    processes = scan.processes
    process_enumeration_error = scan.process_enumeration_error
    run_services = args.target in ("all", "services")
    run_processes = args.target in ("all", "processes")
    show_token = args.target in ("all", "token")
    verbose_token = args.target == "token" and args.verbose

    def metadata_heading(label: str, result: MetadataInventory) -> None:
        line(f"{label} ({result.status}): {len(result.records)}")
        for error in result.errors:
            line(f"  {error}")

    if scan.tasks is not None:
        metadata_heading("Scheduled tasks", scan.tasks)
        if args.verbose or args.target == "tasks":
            print_task_groups(scan.tasks.records, args.verbose, stream)
    if scan.startup is not None:
        metadata_heading("Startup entries", scan.startup)
        if args.verbose or args.target == "startup":
            print_startup_entries(scan.startup.records, args.verbose, stream)
    if scan.system is not None:
        print_system_info(scan.system, args.verbose, stream)
    if scan.users is not None:
        metadata_heading("Local users", scan.users)
        if args.verbose or args.target == "users":
            print_local_users(scan.users.records, args.verbose, stream)
    if scan.sessions is not None:
        metadata_heading("User sessions", scan.sessions)
        if args.verbose or args.target == "users":
            print_user_sessions(scan.sessions.records, args.verbose, stream)
    process_summary = f"Processes collected: {len(processes)}"
    if process_enumeration_error is not None:
        process_summary = f"Process inventory unavailable: {process_enumeration_error}"
    if args.target == "processes":
        line(f"\n{process_summary}")
        if args.verbose and process_enumeration_error is None:
            visible_processes = [
                process
                for process in processes
                if process.name or process.run_as_account or process.exec_path
            ]
            line(f"Records shown: {len(visible_processes)}")
            line(f"PID-only records hidden: {len(processes) - len(visible_processes)}")
            if processes and not visible_processes:
                line("No process metadata available to display")

            for process in visible_processes:
                PID = process.PID
                name = process.name or "Unavailable"
                path = process.exec_path or "Unavailable"
                run_as_account = process.run_as_account or "Unavailable"
                line(f"{PID:>7}  {name:<28}  {run_as_account:<32}  {path}")
            if any(process.collection_errors for process in processes):
                line("\nCollection error details")
                print_process_errors(processes, stream)
        return None

    if show_token:
        line(f"\nAccount: {token.account_name}")
        line(f"Elevated: {token.is_elevated}")
        line(f"Elevation type: {token.elevation_type or 'Unavailable'}")
        line(f"Integrity: {token.integrity_level or 'Unavailable'}")
        line(f"Collection errors: {len(token.collection_errors)}\n")

        if verbose_token:
            admin_status = "Unavailable"
            if token.is_local_admin is not None:
                admin_status = "Yes" if token.is_local_admin else "No"
            line(f"User SID: {token.user_SID or 'Unavailable'}")
            line(f"Administrators group enabled in effective token: {admin_status}")
            print_token_groups(token.groups, stream)
            line("Privileges:")
            if token.privileges is None:
                line("  Privilege inventory unavailable")
            elif not token.privileges:
                line("  No privileges present")
            else:
                rows = sorted(
                    (
                        privilege.name or f"LUID {privilege.luid}",
                        "Enabled" if privilege.is_enabled else "Disabled",
                        privilege.description or "",
                    )
                    for privilege in token.privileges
                )
                for name, state, description in rows:
                    suffix = f" - {description}" if description else ""
                    line(f"  {name}: {state}{suffix}")
            for error in token.collection_errors:
                line(f"  [Token] {error}")


    if not run_services:
        return None

    token_error_count = len(token.collection_errors)
    service_error_count = sum(len(service.collection_errors) for service in scan.services)
    process_error_count = sum(
        len(process.collection_errors) for process in scan.processes
    )
    record_error_count = token_error_count + service_error_count + process_error_count
    enumeration_errors = (scan.process_enumeration_error, scan.service_enumeration_error)
    collection_error_count = record_error_count + sum(error is not None for error in enumeration_errors)
    collection_error_count += sum(len(result.errors) for result in (
                                      scan.tasks, scan.startup, scan.system, scan.users, scan.sessions)
                                  if result is not None)

    line("\nScan summary")
    if scan.service_enumeration_error is None:
        line(f"Services collected: {len(scan.services)}")
        findings_summary = str(len(scan.findings))
    else:
        line(f"Service inventory unavailable: {scan.service_enumeration_error}")
        findings_summary = "Service checks skipped"
    if run_processes:
        line(process_summary)
    line(f"Findings:           {findings_summary}")
    line(f"Collection errors:  {collection_error_count}")

    if args.verbose and record_error_count:
        line("\nCollection error details")

        for error in token.collection_errors:
            line(f"  [Token] {error}")

        for service in scan.services:
            for error in service.collection_errors:
                line(f"[!]--------[Service: {service.name}] {error}")

        print_process_errors(scan.processes, stream)

    if scan.service_enumeration_error is None and not scan.findings:
        line("\nNo findings from the checks completed.")

    for finding in scan.findings:
        line(f"\nID:       {finding.finding_id}")
        line(f"Title:    {finding.title}")
        line(f"Target:   {finding.target}")
        line(f"Severity: {finding.severity}")
        line(f"Description: {finding.description}")
        line("Evidence:")
        for evidence_item in finding.evidence:
            line(f"  - {evidence_item}")
        line(f"Remediation: {finding.remediation}")
        if finding.limitations:
            line("Limitations:")
            for limitation in finding.limitations:
                line(f"  - {limitation}")


def inventory(records, requested: bool, error: str | None = None) -> dict:
    status = "collected" if requested else "not_requested"
    if error is not None:
        status = "unavailable"
    return {"status": status, "records": [asdict(record) for record in records], "error": error}


def render_json(scan: ScanResult, target: str, stream: TextIO) -> None:
    token = scan.token
    token_error = token.enumeration_error if token is not None else None
    report = {
        "schema_version": 1,
        "target": target,
        "inventories": {
            "token": inventory([token] if token is not None and token_error is None else [],
                               token is not None, token_error),
            "services": inventory(scan.services, target in ("all", "services"),
                                  scan.service_enumeration_error),
            "processes": inventory(scan.processes, target in ("all", "processes"),
                                   scan.process_enumeration_error),
            "tasks": metadata_inventory(scan.tasks),
            "startup": metadata_inventory(scan.startup, startup_json_record),
            "system": metadata_inventory(scan.system),
            "users": metadata_inventory(scan.users),
            "sessions": metadata_inventory(scan.sessions),
        },
        "findings": [asdict(finding) for finding in scan.findings],
    }
    json.dump(report, stream, indent=2)
    stream.write("\n")


def startup_json_record(entry: StartupEntry) -> dict:
    # Keep the published schema and field order independent of text-only metadata.
    return {"hive": entry.hive, "key": entry.key, "view": entry.view,
            "name": entry.name, "command": entry.command}


def metadata_inventory(result: MetadataInventory | None, serialize=asdict) -> dict:
    if result is None:
        return inventory((), False)
    return {"status": result.status, "records": [serialize(record) for record in result.records],
            "error": "\n".join(result.errors) or None}


def main(args: argparse.Namespace) -> None:
    scan = collect_scan(args)

    def render(stream: TextIO) -> None:
        if getattr(args, "format", "text") == "json":
            render_json(scan, args.target, stream)
        else:
            render_text(scan, args, stream)

    output = getattr(args, "output", None)
    if output is None:
        render(sys.stdout)
        return

    destination = Path(output)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent,
                                delete=False) as stream:
            temporary = Path(stream.name)
            render(stream)
        temporary.replace(destination)
    except (OSError, UnicodeError) as error:
        print(f"Cannot write report to {destination}: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def cli() -> None:
    parser = argparse.ArgumentParser(
        description="""Escalene is a read-only Windows security auditing tool. It inventories local services, reports the current user’s access context, and highlights permission findings for review.""", add_help=False,)
    parser.add_argument(
        "-?", "-h", "-H", "--help",
        action="help",
        help="Show help dropdown menus",
    )
    parser.add_argument(
        "-V",
        "--verbose",
        action="store_true",
        help="Show detailed inventory records and collection errors",
    )
    parser.add_argument(
        "-T",
        "--target",
        choices=("all", "services", "token", "processes", "tasks", "startup", "system", "users"),
        default="all",
        help="Choose which local checks to run - (default:all)",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="Report format (default: text)")
    parser.add_argument("--output", type=Path, metavar="PATH",
                        help="Write the report to a UTF-8 file")

    if len(sys.argv) == 1:
        parser.print_help()
        raise SystemExit(0)
    
    args = parser.parse_args()
    main(args)


if __name__ == "__main__":
    cli()
