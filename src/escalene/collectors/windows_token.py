from win32 import win32api, win32security
import win32con
import winerror
import pywintypes
from escalene.models import Token, TokenGroup, TokenPrivilege
from escalene.privilege_metadata import PRIVILEGE_DESCRIPTIONS


# pywin32 can expose the DWORD attributes and masks as signed integers.
DWORD_MASK = 0xFFFFFFFF
GROUP_ATTRIBUTE_NAMES = (
    "SE_GROUP_MANDATORY",
    "SE_GROUP_ENABLED_BY_DEFAULT",
    "SE_GROUP_ENABLED",
    "SE_GROUP_OWNER",
    "SE_GROUP_USE_FOR_DENY_ONLY",
    "SE_GROUP_INTEGRITY",
    "SE_GROUP_INTEGRITY_ENABLED",
    "SE_GROUP_RESOURCE",
    "SE_GROUP_LOGON_ID",
)
GROUP_ATTRIBUTE_MASKS = tuple(
    (name, getattr(win32security, name) & DWORD_MASK) for name in GROUP_ATTRIBUTE_NAMES
)

def Open_Process_Token(func):
    def wrapper():
        return win32security.OpenProcessToken(func(), win32con.TOKEN_QUERY)
    return wrapper

@Open_Process_Token
def Get_Current_Process():
    return win32api.GetCurrentProcess()

def Get_Token_Information_TU(token_handle):
    return win32security.GetTokenInformation(token_handle, win32security.TokenUser)

def Get_Token_Information_IE(token_handle):
    return bool(win32security.GetTokenInformation(token_handle, win32security.TokenElevation))

def get_token_elevation_type(token_handle) -> str:
    value = win32security.GetTokenInformation(token_handle, win32security.TokenElevationType)
    labels = {
        win32security.TokenElevationTypeDefault: "Default",
        win32security.TokenElevationTypeFull: "Full",
        win32security.TokenElevationTypeLimited: "Limited",
    }
    return labels.get(value, f"Unknown ({value})")

def Get_Token_Information_IL(token_handle):
        IL_SID = (win32security.GetTokenInformation(token_handle, win32security.TokenIntegrityLevel))[0]
        count = IL_SID.GetSubAuthorityCount()
        RID = IL_SID.GetSubAuthority(count - 1)
        
        if RID == 0x0000: return "Untrusted"
        elif RID == 0x1000: return "Low"
        elif RID == 0x2000: return "Medium"
        elif RID == 0x2100: return "Medium Plus"
        elif RID == 0x3000: return "High"
        elif RID == 0x4000: return "System"
        elif RID == 0x5000: return "Protected Process"
        return f"Unknown ({hex(RID)})"

def Check_Local_Admin():
    ADMIN_SID = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
    return bool(win32security.CheckTokenMembership(None, ADMIN_SID))


def Look_Up_Account_SID(SID):
    return win32security.LookupAccountSid(None, SID)

def Convert_SID_String_SID(user_SID):
    return win32security.ConvertSidToStringSid(user_SID)


def collect_token_privileges(
    token_handle, collection_errors: list[str]
) -> tuple[TokenPrivilege, ...] | None:
    try:
        entries = win32security.GetTokenInformation(token_handle, win32security.TokenPrivileges)
    except pywintypes.error as error:
        collection_errors.append(f"TokenPrivileges: {error.winerror}: {error.strerror}")
        return None

    privileges = []
    for luid, attributes in entries:
        try:
            name = win32security.LookupPrivilegeName(None, luid)
        except pywintypes.error as error:
            collection_errors.append(
                f"LookupPrivilegeName (LUID {luid}): {error.winerror}: {error.strerror}"
            )
            name = None

        privileges.append(
            TokenPrivilege(
                luid=luid,
                attributes=attributes,
                name=name,
                is_enabled=bool(attributes & win32con.SE_PRIVILEGE_ENABLED),
                description=PRIVILEGE_DESCRIPTIONS.get(name) if name is not None else None,
            )
        )
    return tuple(privileges)


def collect_token_groups(
    token_handle, collection_errors: list[str]
) -> tuple[TokenGroup, ...] | None:
    try:
        entries = win32security.GetTokenInformation(token_handle, win32security.TokenGroups)
    except pywintypes.error as error:
        collection_errors.append(f"TokenGroups: {error.winerror}: {error.strerror}")
        return None

    groups = []
    for index, (group_sid, attributes) in enumerate(entries, start=1):
        sid = account_name = None
        try:
            sid = Convert_SID_String_SID(group_sid)
        except pywintypes.error as error:
            collection_errors.append(
                f"TokenGroups entry {index} ConvertSidToStringSid: {error.winerror}: {error.strerror}"
            )

        try:
            name, domain, _ = Look_Up_Account_SID(group_sid)
            account_name = f"{domain}\\{name}" if domain else name
        except pywintypes.error as error:
            if error.winerror != winerror.ERROR_NONE_MAPPED:
                group_label = sid or f"entry {index}"
                collection_errors.append(
                    f"TokenGroups LookupAccountSid ({group_label}): {error.winerror}: {error.strerror}"
                )

        attributes &= DWORD_MASK
        flags = tuple(name for name, mask in GROUP_ATTRIBUTE_MASKS if (attributes & mask) == mask)
        groups.append(TokenGroup(sid=sid, account_name=account_name, attributes=attributes, flags=flags))
    return tuple(groups)


def collect_token_context(
    *, include_privileges: bool = False, include_groups: bool = False
) -> Token:
    SID_string = None
    account_name = "Unknown"
    user_SID_UP = None
    is_elevated = None
    elevation_type = None
    integrity_level = None
    is_local_admin = None
    token_h = None
    enumeration_error = None
    collection_errors = []
    privileges = None
    groups = None
    
    try:
        try:
            token_h = Get_Current_Process()
        except pywintypes.error as error:
            enumeration_error = f"OpenProcessToken\\{error.winerror}: {error.strerror}"
            collection_errors.append(enumeration_error)

        if token_h is not None:
            try:
                user_SID_UP = Get_Token_Information_TU(token_h)
                user_SID_P = user_SID_UP[0]
            except pywintypes.error as error:
                collection_errors.append(f"TokenUser\\{error.winerror}: {error.strerror}",)

            else:
                try:
                    SID_string = Convert_SID_String_SID(user_SID_P)
                except pywintypes.error as error:
                    collection_errors.append(f"ConvertSIDtoStringSID\\{error.winerror}: {error.strerror}",)

                try:
                    name, domain, _ = Look_Up_Account_SID(user_SID_P)
                    account_name = f"{domain}\\{name}" if domain else name
                except pywintypes.error as error:
                    collection_errors.append(f"LookUpAccountSID\\{error.winerror}: {error.strerror}",)

            try:
                is_elevated = Get_Token_Information_IE(token_h)
            except pywintypes.error as error:
                collection_errors.append(f"TokenElevation\\{error.winerror}: {error.strerror}",)

            try:
                elevation_type = get_token_elevation_type(token_h)
            except pywintypes.error as error:
                collection_errors.append(f"TokenElevationType\\{error.winerror}: {error.strerror}")

            try:
                integrity_level = Get_Token_Information_IL(token_h)
            except pywintypes.error as error:
                collection_errors.append(f"TokenIntegrityLevel\\{error.winerror}: {error.strerror}",)

            try:
                is_local_admin = Check_Local_Admin()
            except pywintypes.error as error:
                collection_errors.append(f"CheckTokenMembership\\{error.winerror}: {error.strerror}",)

            if include_privileges:
                privileges = collect_token_privileges(token_h, collection_errors)
            if include_groups:
                groups = collect_token_groups(token_h, collection_errors)
        
    finally:
            if token_h is not None:
                try:
                    win32api.CloseHandle(token_h)
                except pywintypes.error as error:
                    collection_errors.append(f"CloseHandleError:\\{error.winerror}: {error.strerror}",)

    return Token(
        account_name=account_name,
        user_SID=SID_string,
        is_elevated=is_elevated,
        integrity_level=integrity_level,
        is_local_admin=is_local_admin,
        collection_errors=collection_errors,
        privileges=privileges,
        enumeration_error=enumeration_error,
        elevation_type=elevation_type,
        groups=groups,
    )
