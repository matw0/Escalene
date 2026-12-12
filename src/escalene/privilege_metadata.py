"""English descriptions of Windows privileges for inventory reports."""

from collections.abc import Mapping
from types import MappingProxyType


# https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants
PRIVILEGE_DESCRIPTIONS: Mapping[str, str] = MappingProxyType({
    "SeAssignPrimaryTokenPrivilege": "Assign a primary access token to a process.",
    "SeAuditPrivilege": "Write events to the security audit log.",
    "SeBackupPrivilege": "Read files and directories for backup.",
    "SeChangeNotifyPrivilege": "Receive file change notifications and bypass directory traversal checks.",
    "SeCreateGlobalPrivilege": "Create named file mappings in the global namespace.",
    "SeCreatePagefilePrivilege": "Create a system paging file.",
    "SeCreatePermanentPrivilege": "Create permanent objects in the Windows object manager.",
    "SeCreateSymbolicLinkPrivilege": "Create filesystem symbolic links.",
    "SeCreateTokenPrivilege": "Create a primary access token.",
    "SeDebugPrivilege": "Attach a debugger to processes and inspect or change their memory.",
    "SeDelegateSessionUserImpersonatePrivilege": "Obtain an impersonation token for another user in the same session.",
    "SeEnableDelegationPrivilege": "Mark accounts as trusted for delegation.",
    "SeImpersonatePrivilege": "Impersonate a client after the client authenticates.",
    "SeIncreaseBasePriorityPrivilege": "Raise the base scheduling priority of a process.",
    "SeIncreaseQuotaPrivilege": "Change the memory quota of a process.",
    "SeIncreaseWorkingSetPrivilege": "Increase the amount of physical memory a process can keep resident.",
    "SeLoadDriverPrivilege": "Manage the loading and unloading of device drivers.",
    "SeLockMemoryPrivilege": "Keep memory pages resident in physical memory.",
    "SeMachineAccountPrivilege": "Create a computer account in a domain.",
    "SeManageVolumePrivilege": "Carry out disk volume maintenance.",
    "SeProfileSingleProcessPrivilege": "Collect performance data for an individual process.",
    "SeRelabelPrivilege": "Change an object's mandatory integrity label.",
    "SeRemoteShutdownPrivilege": "Shut down a computer over the network.",
    "SeRestorePrivilege": "Write files and directories during a restore.",
    "SeSecurityPrivilege": "Control security auditing and access the security log.",
    "SeShutdownPrivilege": "Shut down the local computer.",
    "SeSyncAgentPrivilege": "Use directory synchronization on a domain controller.",
    "SeSystemEnvironmentPrivilege": "Change configuration values stored in firmware.",
    "SeSystemProfilePrivilege": "Collect performance data across the system.",
    "SeSystemtimePrivilege": "Set the local computer's clock.",
    "SeTakeOwnershipPrivilege": "Take ownership of files and other securable objects.",
    "SeTcbPrivilege": "Operate as a trusted system component.",
    "SeTimeZonePrivilege": "Set the local computer's time zone.",
    "SeTrustedCredManAccessPrivilege": "Use Credential Manager as a trusted caller.",
    "SeUndockPrivilege": "Request removal of a laptop from its docking station.",
    "SeUnsolicitedInputPrivilege": "Read unsolicited input from a terminal device.",
})
