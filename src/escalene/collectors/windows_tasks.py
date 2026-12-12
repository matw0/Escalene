from escalene.models import MetadataInventory, ScheduledTask


TASK_ENUM_HIDDEN = 1
TASK_STATES = {0: "unknown", 1: "disabled", 2: "queued", 3: "ready", 4: "running"}


def _read_folders(root, com_error) -> MetadataInventory[ScheduledTask]:
    pending = [("\\", root)]
    records = []
    errors = []
    source_read = False
    while pending:
        path, folder = pending.pop()
        try:
            tasks = folder.GetTasks(TASK_ENUM_HIDDEN)
            count = tasks.Count
            if count == 0:
                source_read = True
            for index in range(1, count + 1):
                try:
                    task = tasks.Item(index)
                    state = task.State
                    records.append(ScheduledTask(task.Path, TASK_STATES.get(state, f"unknown ({state})"),
                                                 bool(task.Enabled)))
                except com_error as error:
                    errors.append(f"{path} task {index}: {error}")
        except com_error as error:
            errors.append(f"{path} GetTasks: {error}")

        try:
            folders = folder.GetFolders(0)
            for index in range(1, folders.Count + 1):
                try:
                    child = folders.Item(index)
                    pending.append((child.Path, child))
                except com_error as error:
                    errors.append(f"{path} subfolder {index}: {error}")
        except com_error as error:
            errors.append(f"{path} GetFolders: {error}")
    return MetadataInventory(tuple(records), tuple(errors), source_read)


def _read_scheduler(dispatch, com_error) -> MetadataInventory[ScheduledTask]:
    # Keep all COM proxies in this frame and its callees so they are released
    # before the caller balances its apartment initialization.
    scheduler = dispatch("Schedule.Service")
    scheduler.Connect()
    return _read_folders(scheduler.GetFolder("\\"), com_error)


def collect_tasks() -> MetadataInventory[ScheduledTask]:
    import pythoncom
    import winerror
    from win32com.client.dynamic import Dispatch

    initialized = False
    try:
        try:
            pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
            initialized = True
        except pythoncom.com_error as error:
            if error.hresult != winerror.RPC_E_CHANGED_MODE:
                raise
        return _read_scheduler(Dispatch, pythoncom.com_error)
    except pythoncom.com_error as error:
        return MetadataInventory(errors=(f"Task Scheduler: {error}",))
    finally:
        if initialized:
            pythoncom.CoUninitialize()
