from escalene.collectors.windows_services import collect_services
from escalene.collectors.windows_token import collect_token_context
from escalene.analyzers.windows_services import analyze_services
from escalene.collectors.windows_processes import collect_processes
from escalene.models import EnumerationError, Process, ScanResult
import sys
import threading
from contextlib import contextmanager
from itertools import cycle
import argparse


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


def print_process_errors(processes: tuple[Process, ...]) -> None:
    for process in processes:
        for error in process.collection_errors:
            print(f"  [PID: {process.PID}] {error}")


def main(args: argparse.Namespace) -> None:
    print(BANNER)

    run_services = args.target in ("all", "services")
    run_processes = args.target in ("all", "processes")
    show_token = args.target in ("all", "token")
    verbose_token = args.target == "token" and args.verbose
    services = ()
    processes = ()
    process_enumeration_error = None
    service_enumeration_error = None

    if args.target == "services":
        message = "Collecting data for the service audit"
    elif args.target == "token":
        message = "Collecting token information"
    elif args.target == "processes":
        message = "Collecting current processes information"
    else:
        message = "Processing audit for token, service and process enumeration"

    with spinner(message):
        if verbose_token:
            token = collect_token_context(include_privileges=True)
        elif args.target != "processes":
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

    process_summary = f"Processes collected: {len(processes)}"
    if process_enumeration_error is not None:
        process_summary = f"Process inventory unavailable: {process_enumeration_error}"
    if args.target == "processes":
        print(f"\n{process_summary}")
        if args.verbose and process_enumeration_error is None:
            visible_processes = [
                process
                for process in processes
                if process.name or process.run_as_account or process.exec_path
            ]
            print(f"Records shown: {len(visible_processes)}")
            print(f"PID-only records hidden: {len(processes) - len(visible_processes)}")
            if processes and not visible_processes:
                print("No process metadata available to display")

            for process in visible_processes:
                PID = process.PID
                name = process.name or "Unavailable"
                path = process.exec_path or "Unavailable"
                run_as_account = process.run_as_account or "Unavailable"
                print(f"{PID:>7}  {name:<28}  {run_as_account:<32}  {path}")
            if any(process.collection_errors for process in processes):
                print("\nCollection error details")
                print_process_errors(processes)
        return None

    if show_token:
        print(f"\nAccount: {token.account_name}")
        print(f"Elevated: {token.is_elevated}")
        print(f"Integrity: {token.integrity_level}")
        print(f"Collection errors: {len(token.collection_errors)}\n")

        if verbose_token:
            admin_status = "Unavailable"
            if token.is_local_admin is not None:
                admin_status = "Yes" if token.is_local_admin else "No"
            print(f"User SID: {token.user_SID or 'Unavailable'}")
            print(f"Administrators group enabled in effective token: {admin_status}")
            print("Privileges:")
            if token.privileges is None:
                print("  Privilege inventory unavailable")
            elif not token.privileges:
                print("  No privileges present")
            else:
                rows = sorted(
                    (
                        privilege.name or f"LUID {privilege.luid}",
                        "Enabled" if privilege.is_enabled else "Disabled",
                    )
                    for privilege in token.privileges
                )
                for name, state in rows:
                    print(f"  {name}: {state}")
            for error in token.collection_errors:
                print(f"  [Token] {error}")


    if not run_services:
        return None

    findings = analyze_services(services, token) if service_enumeration_error is None else ()
    scan = ScanResult(
        token=token, services=services, findings=findings, processes=processes,
        process_enumeration_error=process_enumeration_error,
        service_enumeration_error=service_enumeration_error,
    )

    token_error_count = len(token.collection_errors)
    service_error_count = sum(len(service.collection_errors) for service in scan.services)
    process_error_count = sum(
        len(process.collection_errors) for process in scan.processes
    )
    record_error_count = token_error_count + service_error_count + process_error_count
    enumeration_errors = (scan.process_enumeration_error, scan.service_enumeration_error)
    collection_error_count = record_error_count + sum(error is not None for error in enumeration_errors)

    print("\nScan summary")
    if scan.service_enumeration_error is None:
        print(f"Services collected: {len(scan.services)}")
        findings_summary = str(len(scan.findings))
    else:
        print(f"Service inventory unavailable: {scan.service_enumeration_error}")
        findings_summary = "Service checks skipped"
    if run_processes:
        print(process_summary)
    print(f"Findings:           {findings_summary}")
    print(f"Collection errors:  {collection_error_count}")

    if args.verbose and record_error_count:
        print("\nCollection error details")

        for error in token.collection_errors:
            print(f"  [Token] {error}")

        for service in scan.services:
            for error in service.collection_errors:
                print(f"[!]--------[Service: {service.name}] {error}")

        print_process_errors(scan.processes)

    if scan.service_enumeration_error is None and not scan.findings:
        print("\nNo findings from the checks completed.")

    for finding in scan.findings:
        print(f"\nID:       {finding.finding_id}")
        print(f"Title:    {finding.title}")
        print(f"Target:   {finding.target}")
        print(f"Severity: {finding.severity}")
        print(f"Description: {finding.description}")
        print("Evidence:")
        for evidence_item in finding.evidence:
            print(f"  - {evidence_item}")
        print(f"Remediation: {finding.remediation}")
        if finding.limitations:
            print("Limitations:")
            for limitation in finding.limitations:
                print(f"  - {limitation}")   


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
        help="Show detailed collection errors",
    )
    parser.add_argument(
        "-T",
        "--target",
        choices=("all", "services", "token", "processes"),
        default="all",
        help="Choose which local checks to run - (default:all)",
    )
    # parser.add_argument(
    #     "--script",
    #     choices=("all", "services", "token", "processes"),
    #     default="all",
    #     help="Choose which local checks to run - (default:all)",
    # )

    if len(sys.argv) == 1:
        parser.print_help()
        raise SystemExit(0)
    
    args = parser.parse_args()
    main(args)


if __name__ == "__main__":
    cli()
