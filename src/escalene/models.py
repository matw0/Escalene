from dataclasses import dataclass
from typing import Literal


class EnumerationError(Exception):
    """A Windows API call failed before inventory records could be enumerated."""


@dataclass(frozen=True)
class ServiceRecord:
    name: str
    display_name: str
    binary_path: str | None = None
    start_type: str | None = None
    run_as_account: str | None = None
    state: str | None = None
    collection_errors: tuple[str, ...] = ()
    can_change_config: bool | None = None

@dataclass(frozen=True)
class Finding:
    finding_id: str
    title: str
    severity: str
    confidence: str
    target: str
    description: str
    evidence: tuple[str, ...]
    remediation: str
    cwe_id: str | None = None
    limitations: tuple[str, ...] = ()

@dataclass(frozen=True)
class TokenPrivilege:
    luid: int
    attributes: int
    name: str | None
    is_enabled: bool
    description: str | None = None


@dataclass(frozen=True)
class TokenGroup:
    sid: str | None
    account_name: str | None
    attributes: int
    flags: tuple[str, ...]


@dataclass(frozen=True)
class Token:
    account_name: str
    user_SID: str | None = None
    is_elevated: bool | None = None
    integrity_level: str | None = None
    is_local_admin: bool | None = None
    collection_errors: tuple[str, ...] = ()
    privileges: tuple[TokenPrivilege, ...] | None = None
    enumeration_error: str | None = None
    elevation_type: str | None = None
    groups: tuple[TokenGroup, ...] | None = None

@dataclass(frozen=True)
class Process:
    PID: int
    name: str | None
    exec_path: str | None
    collection_errors: tuple[str, ...] = ()
    run_as_account: str | None = None

@dataclass(frozen=True)
class ScheduledTask:
    path: str
    state: str
    enabled: bool


@dataclass(frozen=True)
class StartupEntry:
    hive: str
    key: str
    view: str
    name: str
    command: str
    value_type: str | None = None


@dataclass(frozen=True)
class LocalUser:
    username: str
    sid: str | None
    enabled: bool


@dataclass(frozen=True)
class UserSession:
    session_id: int
    username: str | None
    domain: str | None
    state: str
    connection: str | None


@dataclass(frozen=True)
class InstallerPolicyObservation:
    state: Literal["enabled", "disabled", "absent", "unexpected", "unavailable"]
    source: str
    registry_type: int | None = None
    byte_length: int | None = None
    value: int | None = None
    diagnostic: str | None = None


@dataclass(frozen=True)
class InstallerPolicy:
    machine: InstallerPolicyObservation
    current_user: InstallerPolicyObservation


type LsaProtectionState = Literal[
    "explicit_zero",
    "configured_with_uefi_lock",
    "configured_without_uefi_lock",
    "absent",
    "unexpected",
    "unavailable",
]


@dataclass(frozen=True)
class LsaProtectionObservation:
    state: LsaProtectionState
    source: str
    registry_type: int | None = None
    byte_length: int | None = None
    value: int | None = None
    diagnostic: str | None = None


@dataclass(frozen=True)
class SystemInfo:
    edition: str | None = None
    display_version: str | None = None
    build_number: int | None = None
    update_build_revision: int | None = None
    native_architecture: str | None = None
    installer_policy: InstallerPolicy | None = None
    lsa_protection: LsaProtectionObservation | None = None


@dataclass(frozen=True)
class MetadataInventory[T]:
    records: tuple[T, ...] = ()
    errors: tuple[str, ...] = ()
    # A successfully read source can be empty even when a sibling is inaccessible.
    source_read: bool = False

    @property
    def status(self) -> str:
        if not self.errors:
            return "collected"
        return "partial" if self.source_read or self.records else "unavailable"


@dataclass(frozen=True)
class ScanResult:
    token: Token | None = None
    services: tuple[ServiceRecord, ...] = ()
    findings: tuple[Finding, ...] = ()
    processes: tuple[Process, ...] = ()
    process_enumeration_error: str | None = None
    service_enumeration_error: str | None = None
    tasks: MetadataInventory[ScheduledTask] | None = None
    startup: MetadataInventory[StartupEntry] | None = None
    system: MetadataInventory[SystemInfo] | None = None
    users: MetadataInventory[LocalUser] | None = None
    sessions: MetadataInventory[UserSession] | None = None

