from escalene.models import LocalUser, MetadataInventory, UserSession


# Only workstation and non-domain-controller server product types have the
# local account scope we intend to enumerate. GetVersionEx(1) returns the
# extended OSVERSIONINFOEX fields, including wProductType at index eight.
LOCAL_ACCOUNT_PRODUCT_TYPES = (1, 3)
SESSION_STATES = {
    0: "active", 1: "connected", 2: "connect_query", 3: "shadow",
    4: "disconnected", 5: "idle", 6: "listen", 7: "reset", 8: "down", 9: "init",
}


def collect_local_users() -> MetadataInventory[LocalUser]:
    import pywintypes
    import win32api
    import win32net
    import win32netcon
    import win32security

    try:
        product_type = win32api.GetVersionEx(1)[8]
    except pywintypes.error as error:
        return MetadataInventory(errors=(f"GetVersionEx (product type): {error}",))
    if product_type not in LOCAL_ACCOUNT_PRODUCT_TYPES:
        return MetadataInventory(errors=(
            f"Local account enumeration unavailable for product type {product_type}; "
            "the account database may have domain scope",
        ))

    records = []
    errors = []
    computer = None
    try:
        computer = win32api.GetComputerName()
    except pywintypes.error as error:
        errors.append(f"GetComputerName: {error}")

    resume = 0
    seen_resumes = set()
    source_read = False
    while True:
        try:
            # Level 20 provides the account flags and RID, without a password.
            users, _, resume = win32net.NetUserEnum(
                None, 20, win32netcon.FILTER_NORMAL_ACCOUNT, resume,
            )
        except pywintypes.error as error:
            errors.append(f"NetUserEnum: {error}")
            break
        source_read = True
        for user in users:
            username = user["name"]
            enabled = not bool(user["flags"] & win32netcon.UF_ACCOUNTDISABLE)
            sid = None
            if computer:
                try:
                    identity, domain, account_type = win32security.LookupAccountName(
                        None, f"{computer}\\{username}",
                    )
                    # A scoped name and matching RID avoid attributing a SID
                    # from another authority or a replaced account to this row.
                    if (domain.casefold() == computer.casefold()
                            and account_type == win32security.SidTypeUser
                            and identity.GetSubAuthority(identity.GetSubAuthorityCount() - 1)
                            == user["user_id"]):
                        sid = win32security.ConvertSidToStringSid(identity)
                    else:
                        errors.append(f"LookupAccountName ({username}): local account identity changed or did not match")
                except pywintypes.error as error:
                    errors.append(f"LookupAccountName ({username}): {error}")
            records.append(LocalUser(username, sid, enabled))
        if not resume:
            break
        if resume in seen_resumes:
            errors.append("NetUserEnum: repeated continuation handle")
            break
        seen_resumes.add(resume)

    return MetadataInventory(tuple(records), tuple(errors), source_read)


def collect_user_sessions() -> MetadataInventory[UserSession]:
    import pywintypes
    import win32ts

    # The current-server pseudo-handle is borrowed. Pywin32 manages native
    # enumeration/query buffers itself; no server handle is opened or owned.
    server = win32ts.WTS_CURRENT_SERVER_HANDLE
    try:
        sessions = win32ts.WTSEnumerateSessions(server)
    except pywintypes.error as error:
        return MetadataInventory(errors=(f"WTSEnumerateSessions: {error}",))

    records = []
    errors = []
    for session in sessions:
        session_id = session["SessionId"]

        def query(field: int, label: str):
            try:
                return win32ts.WTSQuerySessionInformation(server, session_id, field)
            except pywintypes.error as error:
                errors.append(f"WTSQuerySessionInformation ({session_id}, {label}): {error}")
                return None

        username = query(win32ts.WTSUserName, "user name")
        if username == "":
            # The query succeeded but there is no named user in this session.
            continue
        domain = query(win32ts.WTSDomainName, "domain")
        protocol = query(win32ts.WTSClientProtocolType, "client protocol")
        state = SESSION_STATES.get(session["State"], f"unknown ({session['State']})")
        connection = None if protocol is None else {0: "console", 2: "rdp"}.get(
            protocol, f"unknown ({protocol})",
        )
        records.append(UserSession(session_id, username, domain or None, state, connection))

    return MetadataInventory(tuple(records), tuple(errors), source_read=True)
