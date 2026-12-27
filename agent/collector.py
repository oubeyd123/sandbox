"""Collects what happens to the test folder, and runs the sample.

Sysmon logs file creations and deletions with their process, but not renames or edits.
Two sources fill that gap:
  - a folder watcher (ReadDirectoryChangesW): exact old and new names, but no process;
  - Windows file auditing (Security event 4663): the process that touched each file.
The host matches the two by path and time. Both only cover the test folder.
"""

import hashlib
import logging
import os
import queue
import random
import re
import time
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

import pywintypes
import win32api
import win32con
import win32event
import win32process
import win32security
import win32file

import sysmon

SECURITY = "Security"
ACTIONS = {1: "added", 2: "removed", 3: "modified", 4: "renamed_from", 5: "renamed_to"}
# Access bits from Security event 4663, for files: what the process was allowed to do.
ACCESS = {0x2: "write", 0x4: "append", 0x100: "write_attributes", 0x10000: "delete",
          0x40000: "change_permissions", 0x80000: "change_owner"}
# Audit only changes, not reads, so the log stays small and the agent's own reads are silent.
AUDIT_RIGHTS = "WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership"
MAX_BASELINE = 2000  # files hashed at the start


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def event(kind, pid=None, image=None, **data):
    return {"kind": kind, "ts": utc_now(), "pid": pid, "ppid": None, "image": image,
            "data": {k: v for k, v in data.items() if v is not None}}


def prepare_folder(folder):
    """Create the test folder, turn on file auditing and put an audit rule on the folder.

    Done at the start of every task, so it does not depend on how the snapshot was made.
    """
    Path(folder).mkdir(parents=True, exist_ok=True)
    script = (
        "$ErrorActionPreference='Stop';"
        "auditpol /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null;"
        "if ($LASTEXITCODE) { throw 'auditpol failed' };"
        # A sample without administrator rights must still be able to change the files.
        f"icacls '{folder}' /grant '*S-1-5-32-545:(OI)(CI)M' /T /Q | Out-Null;"
        "if ($LASTEXITCODE) { throw 'icacls failed' };"
        f"$acl = Get-Acl -LiteralPath '{folder}' -Audit;"
        f"$rule = New-Object Security.AccessControl.FileSystemAuditRule("
        # The SID of Everyone, whose name depends on the Windows language.
        f"(New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'),'{AUDIT_RIGHTS}',"
        "'ContainerInherit,ObjectInherit','None','Success');"
        "$acl.SetAuditRule($rule);"
        f"Set-Acl -LiteralPath '{folder}' -AclObject $acl"
    )
    # The GUID is the "File System" audit subcategory; its name depends on the Windows language.
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, timeout=120,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError(f"Could not turn on auditing for {folder}: {result.stderr.strip()[:500]}")


def baseline(folder):
    """One event per file in the test folder: path, size and SHA-256, before the sample runs."""
    events = []
    for root, _dirs, files in os.walk(folder):
        for name in sorted(files):
            if len(events) >= MAX_BASELINE:
                return events
            path = os.path.join(root, name)
            try:
                digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
                size = os.path.getsize(path)
            except OSError as error:
                digest, size = f"unreadable: {error.strerror}", None
            events.append(event("baseline_file", path=path, size=size, sha256=digest))
    return events


class FolderWatcher(threading.Thread):
    """Reports every change under the folder. Never stops; it is a daemon thread."""

    FLAGS = (win32con.FILE_NOTIFY_CHANGE_FILE_NAME | win32con.FILE_NOTIFY_CHANGE_DIR_NAME
             | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE | win32con.FILE_NOTIFY_CHANGE_SIZE)

    def __init__(self, folder):
        super().__init__(daemon=True)
        self.folder = str(folder)
        self.events = queue.Queue()
        self.handle = win32file.CreateFile(
            self.folder, 0x0001,  # FILE_LIST_DIRECTORY
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
            None, win32con.OPEN_EXISTING, win32con.FILE_FLAG_BACKUP_SEMANTICS, None)

    def run(self):
        while True:
            try:
                changes = win32file.ReadDirectoryChangesW(self.handle, 64 * 1024, True, self.FLAGS, None, None)
            except pywintypes.error as error:
                logging.error("Folder watcher stopped: %s", error)
                self.events.put(event("fs_change", action="watcher_error", path=self.folder,
                                      error=str(error)))
                return
            if not changes:  # the buffer overflowed: some changes were lost
                self.events.put(event("fs_change", action="overflow", path=self.folder))
                continue
            old, last = None, None
            for code, name in changes:
                action, path = ACTIONS.get(code, str(code)), os.path.join(self.folder, name)
                if action == "renamed_from":
                    old = path
                    continue
                if action == "renamed_to":
                    item = event("fs_change", action="renamed", path=path, old_path=old)
                    old = None
                else:
                    item = event("fs_change", action=action, path=path)
                key = (item["data"]["action"], item["data"]["path"])
                if key != last:  # one write often gives several "modified" in a row
                    self.events.put(item)
                last = key

    def drain(self):
        items = []
        while True:
            try:
                items.append(self.events.get_nowait())
            except queue.Empty:
                return items


def audit_reader(folder):
    """Turns Security event 4663 into file_access events, for paths in the folder only."""
    prefix = str(folder).rstrip("\\").lower() + "\\"

    def convert(event_id, fields):
        if event_id == 1102:  # "The audit log was cleared"
            return {"kind": "sensor_status", "ts": sysmon.event_time(fields), "pid": None, "ppid": None,
                    "image": None, "data": {"what": "security_log_cleared"}}
        path = fields.get("ObjectName") or ""
        if event_id != 4663 or not (path.lower() + "\\").startswith(prefix):
            return None
        try:
            mask = int(fields.get("AccessMask") or "0", 16)
            pid = int(fields.get("ProcessId") or "0", 16)  # written in hex in this event
        except ValueError:
            return None
        rights = [name for bit, name in ACCESS.items() if mask & bit]
        if not rights:
            return None
        return {"kind": "file_access", "ts": sysmon.event_time(fields), "pid": pid, "ppid": None,
                "image": fields.get("ProcessName") or None,
                "data": {"path": path, "access": ",".join(rights), "mask": mask,
                         "object_type": fields.get("ObjectType")}}

    return convert


class OutsideHelper:
    """Test T3 only: a program that is not the sample's child renames the files in the test folder.

    It is started before the sample, waits, and adds .bak to every name 5 seconds after the sample
    started. The report must show it as unrelated to the sample.
    """

    DELAY = 5

    def __init__(self, folder, flag):
        if "'" in f"{folder}{flag}":
            raise ValueError("bad test folder")
        self.flag, self.due = Path(flag), None
        self.flag.unlink(missing_ok=True)
        script = (
            "$end = (Get-Date).AddMinutes(10);"
            f"while (-not (Test-Path -LiteralPath '{flag}')) {{"
            " if ((Get-Date) -gt $end) { exit 1 }; Start-Sleep -Milliseconds 200 };"
            # The list is complete before the first rename, or new names would be found again.
            f"$files = @(Get-ChildItem -LiteralPath '{folder}' -Recurse -File);"
            "foreach ($f in $files) { Rename-Item -LiteralPath $f.FullName -NewName ($f.Name + '.bak') }")
        self.process = subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                                        creationflags=subprocess.CREATE_NO_WINDOW)
        logging.info("Test helper started, PID %s", self.process.pid)

    def sample_started(self):
        self.due = time.monotonic() + self.DELAY

    def __call__(self):
        if self.due is not None and time.monotonic() >= self.due:
            self.due = None
            self.flag.touch()
            logging.info("Test helper told to rename the files")


SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def save_sample(content, name, folder):
    """Write the sample to disk under a safe name ending in .exe and return its path."""
    name = SAFE_NAME.sub("_", Path(name).name)[:100] or "sample.exe"
    if not name.lower().endswith(".exe"):
        name += ".exe"
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(content)
    return path


class Mouse:
    """Moves the mouse now and then, in small steps, as a person would. Never clicks."""

    def __init__(self):
        self.next = time.monotonic() + random.uniform(2, 5)

    def __call__(self):
        if time.monotonic() < self.next:
            return
        self.next = time.monotonic() + random.uniform(3, 8)
        try:
            import ctypes
            import ctypes.wintypes
            user32 = ctypes.windll.user32
            width, height = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
            point = ctypes.wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(point))
            goal_x, goal_y = random.randint(50, max(51, width - 50)), random.randint(50, max(51, height - 50))
            for step in range(1, 11):
                user32.SetCursorPos(point.x + (goal_x - point.x) * step // 10, point.y + (goal_y - point.y) * step // 10)
                time.sleep(0.02)
        except (OSError, AttributeError, ValueError):
            pass  # no desktop (locked screen): nothing to move


ADMINISTRATORS = ("S-1-5-32-544", "S-1-5-114")  # Administrators; local account in Administrators
LOGON_ID = 0xC0000000  # SE_GROUP_LOGON_ID: the group that stands for this logon session
MEDIUM = "S-1-16-8192"  # the integrity level of a normal program


def limited_token():
    """The agent's own token without administrator power, for the sample.

    The Administrators groups can only deny access, every privilege is removed, and the integrity
    level is Medium while the agent's is High. Windows then refuses the sample the agent's memory
    (where the session token is), stopping the agent or Sysmon, and the agent's files.
    """
    own = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32con.TOKEN_DUPLICATE | win32con.TOKEN_QUERY | win32con.TOKEN_ASSIGN_PRIMARY | win32con.TOKEN_ADJUST_DEFAULT)
    disable = [(win32security.ConvertStringSidToSid(sid), 0) for sid in ADMINISTRATORS]
    token = win32security.CreateRestrictedToken(own, win32security.DISABLE_MAX_PRIVILEGE, disable, None, None)
    win32security.SetTokenInformation(token, win32security.TokenIntegrityLevel,
                                      (win32security.ConvertStringSidToSid(MEDIUM), win32security.SE_GROUP_INTEGRITY))
    # An elevated token gives what it creates to Administrators and SYSTEM only. The sample is neither
    # now, so it could not open its own objects and died while loading (0xC0000142). Give them to the
    # user and this logon instead.
    user = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    owners = [user, win32security.ConvertStringSidToSid("S-1-5-18")]
    owners += [sid for sid, attributes in win32security.GetTokenInformation(token, win32security.TokenGroups)
               if attributes & LOGON_ID == LOGON_ID]
    acl = win32security.ACL()
    for sid in owners:
        acl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, sid)
    win32security.SetTokenInformation(token, win32security.TokenOwner, user)
    win32security.SetTokenInformation(token, win32security.TokenDefaultDacl, acl)
    return token


class Started:
    """A process started with CreateProcessAsUser, with the part of Popen the agent uses."""

    def __init__(self, handle, pid):
        self._handle, self.pid, self.returncode = handle, pid, None

    def poll(self):
        if self.returncode is None and win32event.WaitForSingleObject(self._handle, 0) == win32event.WAIT_OBJECT_0:
            self.returncode = win32process.GetExitCodeProcess(self._handle)
        return self.returncode


def launch(path, workdir, as_admin=False):
    """Start the sample in its own console window; with as_admin it keeps the agent's rights.

    Returns an object with pid, poll() and returncode.
    """
    if as_admin:
        return subprocess.Popen([str(path)], cwd=str(workdir), creationflags=subprocess.CREATE_NEW_CONSOLE)
    info = win32process.STARTUPINFO()
    info.lpDesktop = "winsta0\\default"
    process, thread, pid, _ = win32process.CreateProcessAsUser(
        limited_token(), str(path), subprocess.list2cmdline([str(path)]), None, None, False,
        win32process.CREATE_NEW_CONSOLE, None, str(workdir), info)
    thread.Close()
    return Started(process, pid)
