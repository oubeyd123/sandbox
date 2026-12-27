"""Process tree, attribution and detection rules.

The one principle: an event seen in the VM is not necessarily caused by the sample.
Only events of the sample's process tree count toward the verdict:
  - the root is the process the agent started (its PID comes from the agent itself);
  - every process the root or its descendants start joins the tree (Sysmon parent links,
    by process GUID, so a reused PID is never confused with an old process);
  - a process outside the tree joins it only with evidence: the tree injected a thread into it.
  - a process the tree started indirectly also joins: one started through WMI while the tree
    runs, or one whose program or command line the tree wrote or named first (a dropped file,
    schtasks /tr, sc binPath=, wmic process call create, a service or Run key value).
    These are the usual ways to start a process without being its parent.
Everything else is "outside the tree" (or "unknown" when no process could be identified)
and is reported, but never counted against the sample.

Without a task (live monitor mode) there is no sample PID; then any program started from
the desktop (explorer.exe) is treated as a root.

Every value here comes from the VM and is untrusted: rules only compare text.
"""

import ipaddress
import json
import re
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

import families

# Raise this when a rule, a threshold or the attribution changes: every run stores it (db.py), so a
# report rebuilt later can say which rules judged the run.
RULES_VERSION = "2026.12.27"

HIGH, MEDIUM, INFO = "high", "medium", "info"
MAX_EVIDENCE = 50  # event ids kept per rule; the first ones are the interesting ones
MATCH_SECONDS = 5  # a folder change and the audit event that names its process: max time apart
# "Mass" activity in the test folder: at least MASS_COUNT files, or at least MASS_MIN files that
# are also MASS_SHARE of the folder's files. Harmless samples touch a few files; incidents touch many.
MASS_COUNT, MASS_MIN, MASS_SHARE = 10, 3, 0.5
SEVERAL_COUNT = 5  # originals renamed or deleted: too few for "mass", too many to call harmless


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    mitre: str | None
    why: str  # one line for the dashboard and the report


RULES = {r.id: r for r in [
    Rule("mass_rename", "Mass renaming in the test folder", HIGH, "T1486",
         "Renamed many files of the test folder and changed their extensions, as ransomware does when it "
         "encrypts them."),
    Rule("mass_delete", "Mass deletion in the test folder", HIGH, "T1485",
         "Deleted many files of the test folder, or renamed some and deleted others."),
    Rule("run_key", "Run key persistence", MEDIUM, "T1547.001",
         "Added itself to a Run key, so it starts again at every login."),
    Rule("startup_folder", "Startup folder persistence", MEDIUM, "T1547.001",
         "Put a file in the Startup folder, so it starts again at every login."),
    Rule("scheduled_task", "Scheduled task created", MEDIUM, "T1053.005",
         "Created a scheduled task, a common way to run again later."),
    Rule("shadow_delete", "Backups or repair switched off", HIGH, "T1490",
         "Deleted Windows backups (shadow copies) or stopped Windows repairing itself, as ransomware does."),
    Rule("defender", "Defender tampering", HIGH, "T1562.001",
         "Changed Microsoft Defender settings to weaken it."),
    Rule("injection", "Code injection", HIGH, "T1055",
         "Started a thread inside another process to hide its code there."),
    Rule("tampering", "Tampering with the monitoring", HIGH, "T1562.002",
         "Tried to stop Sysmon, the sandbox agent or Windows event logging, or to clear the logs."),
    Rule("run_download", "Runs what it downloaded", HIGH, "T1105",
         "Started a program it had just downloaded (the fake internet gave it a harmless stand-in)."),
    Rule("exfil", "Sends test-folder files away", HIGH, "T1041",
         "Sent a file of the test folder to a server (caught by the fake internet)."),
    Rule("mass_modify", "Mass modification in the test folder", MEDIUM, "T1565.001",
         "Rewrote many files of the test folder."),
    Rule("mass_rename_same_ext", "Mass renaming, extensions kept", MEDIUM, None,
         "Renamed many files of the test folder but kept their extensions, as a photo or document organizer does."),
    Rule("several_changed", "Several original files renamed or deleted", MEDIUM, "T1485",
         "Renamed or deleted several files that were in the test folder before it started."),
    Rule("ransom_note", "Possible ransom note", MEDIUM, None,
         "Created a file whose name looks like a ransom note in the test folder."),
    Rule("exe_dropped", "Executable dropped", MEDIUM, None,
         "Wrote a program or script into AppData or Temp (PyInstaller's own unpacking excluded)."),
    Rule("download", "Downloads a program", MEDIUM, "T1105",
         "Downloaded a program or script from the internet."),
    Rule("upload", "Uploads data", MEDIUM, None,
         "Sent more than 10 KB to a server."),
    *(Rule(*row) for row in families.RULES),
    # Information only: harmless programs do these too, so they never change the verdict.
    Rule("shell", "Shell started", INFO, "T1059", "Started a command shell."),
    Rule("network", "Network attempt", INFO, None, "Looked up a domain or connected to an internet address."),
    Rule("vm_check", "Checks for a VM or sandbox", INFO, "T1497.001",
         "Ran a command that looks for VirtualBox, VMware, KVM or another VM. If it then does nothing, "
         "it may be hiding what it really does."),
    Rule("agent_read", "Opened the sandbox agent to read it", INFO, "T1057",
         "Opened the sandbox agent with rights to read it. Tools that list all programs do this too."),
    Rule("folder_changes", "Changes in the test folder", INFO, None,
         "Created, changed, renamed or deleted a few files of the test folder."),
]}

SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}
RUN_KEY = re.compile(r"\\CurrentVersion\\Run(Once)?(Ex)?\\", re.I)
DEFENDER_KEY = re.compile(r"\\(Policies\\)?Microsoft\\Windows Defender\\", re.I)
DEFENDER_CMD = re.compile(r"\b(Set|Add)-MpPreference\b|\bsc(\.exe)?\s+(stop|config|delete)\s+WinDefend\b", re.I)
SCHTASKS_CMD = re.compile(r"[/-]create\b", re.I)
TASK_CMD = re.compile(r"\bRegister-ScheduledTask\b", re.I)
SHADOW_CMD = re.compile(
    r"vssadmin(\.exe)?\b.*\bdelete\s+shadows"
    r"|wmic(\.exe)?\b.*\bshadowcopy\b.*\bdelete"
    r"|win32_shadowcopy\b.*\b(delete|remove)", re.I)
TAMPER_CMD = re.compile(
    r"\b(sc|net)(\.exe)?\s+(stop|delete|config|pause)\s+\"?sysmon"
    r"|\bsysmon(64)?(\.exe)?\b.*\s-u\b"
    r"|\bfltmc(\.exe)?\s+(unload|detach)\b"
    r"|\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bwevtutil(\.exe)?\s+(sl|set-log)\b.*/e:false"
    r"|\b(Clear|Remove|Limit)-EventLog\b"
    r"|\bauditpol(\.exe)?\b.*(/clear|/remove|:disable)"
    r"|\b(sc|net)(\.exe)?\s+(stop|delete|config|pause)\s+\"?svchelper"
    r"|\bsvchelper(64)?(\.exe)?\b.*\s-u\b"
    r"|\b(taskkill|Stop-Process|kill)\b.*\bupdatehelper\b"
    r"|\bschtasks(\.exe)?\b.*/(end|delete|change)\b.*(SandboxAgent|UpdateHelper)"
    r"|\b(Stop|Unregister|Disable)-ScheduledTask\b.*(SandboxAgent|UpdateHelper)"
    r"|\b(Stop|Set|Suspend)-Service\b.*\b(sysmon|svchelper)", re.I)
# Commands that look for a VM or sandbox by name. Only names: a harmless program may well ask
# for the computer model, but it has no reason to look for "VirtualBox".
VM_CHECK = re.compile(
    r"vbox|virtualbox|vmware|vmtoolsd|qemu|innotek|xenservice|sandboxie|ven_80ee|ven_15ad"
    r"|08[-:]00[-:]27|\bkvm\b|virtio|ven_1af4|ven_1b36|52[-:]54[-:]00", re.I)
FAKE_KINDS = {"fake_dns", "fake_http", "fake_tls", "fake_tcp"}
UPLOAD_BYTES = 10_240
PORT_SECONDS = 300  # a Sysmon connection and a fake-internet request with the same port, this close
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
# Commands that start a program without being its parent. The group is the command it will run.
LAUNCH_CMDS = [re.compile(p, re.I) for p in (
    r"\bprocess\s+call\s+create\s+(.+)$",                          # wmic
    r"(?:^|\s)[/-]tr\s+(\"[^\"]+\"|'[^']+'|\S+)",                     # schtasks /create /tr
    r"\bbinpath=\s*(\"[^\"]+\"|\S+)",                                # sc create
    r"\bWin32_Process\b[^\"']{0,200}?\bCreate\b[^\"']{0,200}?(\"[^\"]+\"|'[^']+')",  # PowerShell WMI
    r"\b(?:New-ScheduledTaskAction|New-Service)\b.*?-(?:Execute|BinaryPathName)\s+(\"[^\"]+\"|'[^']+'|\S+)",
)]
SERVICE_IMAGE = re.compile(r"\\Services\\[^\\]+\\ImagePath$", re.I)
LAUNCHABLE = re.compile(r"\.(exe|scr|com|bat|cmd|ps1|vbs|js|hta)$", re.I)
DROPPED = re.compile(r"\.(exe|dll|scr|ps1|bat|cmd|vbs|js)$", re.I)
DROP_FOLDER = re.compile(r"\\(AppData|Temp)\\", re.I)
PYINSTALLER = re.compile(r"\\_MEI\d+\\", re.I)  # where a one-file PyInstaller program unpacks itself
# A name that says it is a ransom note, and names many harmless programs use too. The second kind
# only counts next to many changed files.
RANSOM_NOTE = re.compile(r"(decrypt|ransom|(recover|restore|unlock)[^\\a-z]{0,3}(my|your|all)?[^\\a-z]{0,3}files)[^\\]*\.(txt|html?|hta)$", re.I)
MAYBE_NOTE = re.compile(r"(readme|read_me|recover|restore|how.?to|instruction)[^\\]*\.(txt|html?|hta)$", re.I)
STARTUP_FOLDER = re.compile(r"\\Start Menu\\Programs\\Start-?up\\(?!desktop\.ini$)", re.I)
# Programs that only show or search text: a dangerous command in their arguments is not run.
READERS = {"findstr.exe", "find.exe", "notepad.exe", "more.com"}
ECHO = re.compile(r"\becho\b[^&|>;\r\n]*", re.I)
# Rights that let a process stop or change the agent: terminate, new thread, write memory, suspend.
AGENT_CHANGE = 0x0001 | 0x0002 | 0x0008 | 0x0020 | 0x0800
DNS_TIMEOUT = "1460"  # Windows' code for "no server answered"
LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
FILE_KINDS = {"fs_change", "file_access", "file_create", "file_delete", "baseline_file", "sample_start"}


def command_key(text):
    """A command line in one form: program name without folder and .exe, lower case, no quotes.

    So 'cmd /c x.bat' and '"C:\\Windows\\system32\\cmd.exe" /c x.bat' compare equal.
    """
    text = (text or "").strip()
    match = re.match(r'"([^"]*)"\s*(.*)', text, re.S) or re.match(r"(\S*)\s*(.*)", text, re.S)
    program, rest = match.groups()
    program = base_name(program)
    if program.endswith(".exe"):
        program = program[:-4]
    rest = " ".join(rest.replace('"', " ").replace("'", " ").lower().split())
    return f"{program} {rest}".strip()


def base_name(path):
    return re.split(r"[\\/]", path or "")[-1].lower()


def extension(path):
    name = base_name(path)
    return name.rsplit(".", 1)[1] if "." in name else ""


def when(event):
    try:
        return datetime.fromisoformat((event.get("ts") or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def is_internet(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not any(ip in net for net in LOCAL_NETS if net.version == ip.version)


PERSISTENCE = {"run_key", "startup_folder", "scheduled_task", "service_install"}


def combination(rule_ids):
    """Why medium findings together are malicious although each alone is only suspicious, or None."""
    found = set(rule_ids)
    if len(found & PERSISTENCE) >= 2:
        return "it made itself start again in more than one way"
    if found & PERSISTENCE and found & {"exe_dropped", "download"}:
        return "it brought in a program and also made something start again by itself"
    if "ransom_note" in found and found & {"mass_modify", "several_changed", "mass_rename_same_ext"}:
        return "it changed many files and left a note, as ransomware does"
    medium = {r for r in found if r in RULES and RULES[r].severity == MEDIUM}
    if len(medium) >= 3:
        return f"it did {len(medium)} different suspicious things"
    return None


def verdict_of(rule_ids):
    rule_ids = set(rule_ids)
    if combination(rule_ids):
        return "malicious"
    severities = {RULES[r].severity for r in rule_ids if r in RULES}
    if HIGH in severities:
        return "malicious"
    if MEDIUM in severities:
        return "suspicious"
    return "clean"


def is_mass(count, folder_files):
    return count >= MASS_COUNT or (count >= MASS_MIN and count >= MASS_SHARE * max(folder_files, 1))


class Engine:
    """Rule state for one analysis. Feed it events in id order; it remembers the processes."""

    def __init__(self, sample_mode=False):
        self.sample_mode = sample_mode
        self.sample_pid = None
        self.sample_event = None
        self.root = None
        self.test_folder = None
        self.procs = {}       # process key → dict
        self.by_pid = {}      # pid → key of the newest process with that pid
        self.owner = {}       # event id → process key, for events whose process is known
        self.in_tree = {}     # event id → True if its process was in the sample's tree at that time
        self.matches = {}     # rule id → [event ids]
        self.baseline = []    # baseline_file events
        self.changes = []     # fs_change events in the test folder
        self.accesses = {}    # lower-case path → events that name the process behind a change to it
        self.exits = []       # sample_exit events
        self.errors = []      # sample_error events
        self.launches = []    # (command key, event id): commands the tree asked something else to run
        self.written = {}     # lower-case path → event id: programs and scripts the tree wrote
        self.sensor_events = []  # sensor_status events: Sysmon stopped, logs cleared
        self.ports = {}       # source port → [(process, time)] from Sysmon's connection events
        self.waiting = {}     # source port → fake-internet events whose process is not known yet
        self.downloads = {}   # SHA-256 → event id: programs the fake internet gave the tree
        self.vm_checks = []   # event ids of the tree's VM checks
        self.families = families.Watcher()
        self.python_folders = set()  # _MEI folders holding a Python DLL: PyInstaller really made them
        self.unanswered = []  # event ids of the tree's domain lookups that no server answered
        self.fake_events = {}  # event id → fake-internet event
        self.last_ts = None

    # ---- processes -------------------------------------------------------------------------

    def _start(self, event):
        data = event["data"]
        key = data.get("guid") or f"pid-{event['pid']}-{event['id']}"
        parent = data.get("parent_guid")
        if parent not in self.procs:
            parent = self.by_pid.get(event["ppid"])
        if parent == key:
            parent = None
        proc = {"key": key, "pid": event["pid"], "ppid": event["ppid"], "name": base_name(event["image"]),
                "image": event["image"], "parent": parent, "children": [], "new": not data.get("snapshot"),
                "scope": False, "via": None, "link": None, "guid": data.get("guid"), "start_id": event["id"], "started": event["ts"],
                "end_id": None, "ended": None, "command_line": data.get("command_line"),
                "hashes": (data.get("hashes") or "").lower()}
        self.procs[key] = proc
        if parent in self.procs:
            self.procs[parent]["children"].append(key)
        if event["pid"] is not None:
            self.by_pid[event["pid"]] = key
        parent_proc = self.procs.get(parent)
        if proc["new"]:
            if parent_proc and parent_proc["scope"]:
                proc["scope"], proc["via"] = True, "child"
            elif self._is_root(proc):
                self._join(key, "sample")
            elif self.root and self.sample_mode:
                how, evidence = self._indirect_launch(proc, parent_proc)
                if how:
                    self._join(key, how, evidence)
        return proc, parent_proc

    def _indirect_launch(self, proc, parent):
        """How the tree started this process without being its parent, and the event that shows it."""
        command = proc["command_line"] or proc["image"] or ""
        key, lower = command_key(command), command.lower()
        for wanted, event_id in self.launches:
            if key == wanted or (" " in wanted and key.startswith(wanted + " ")) or (len(wanted) >= 16 and wanted in key):
                return f"started for the tree by a command (#{event_id})", event_id
        for path, event_id in self.written.items():
            if (proc["image"] or "").lower() == path or path in lower:
                return f"started from a file the tree wrote (#{event_id})", event_id
        for digest, event_id in self.downloads.items():
            if digest in proc["hashes"]:
                return f"started from a program the tree downloaded (#{event_id})", event_id
        if parent and parent["name"] == "wmiprvse.exe" and any(not p["ended"] for p in self.tree()):
            # The evidence is its own start record: it names WMI's service as the parent.
            return "started through WMI while the tree was running", proc["start_id"]
        return None, None

    def _note_launch(self, text, event_id):
        text = (text or "").strip()
        if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
            text = text[1:-1]
        key = command_key(text)
        if key:
            self.launches.append((key, event_id))

    def _is_root(self, proc):
        if self.sample_mode:
            if self.root is None and self.sample_pid is not None and proc["pid"] == self.sample_pid:
                self.root = proc["key"]
                return True
            return False
        seen, parent = 0, self.procs.get(proc["parent"])
        while parent and seen < 64:  # walk up; the limit stops a loop of bad parent links
            if parent["name"] == "explorer.exe":
                return True
            parent, seen = self.procs.get(parent["parent"]), seen + 1
        return False

    def _join(self, key, via, evidence=None):
        """Put a process and its known descendants into the sample's tree.

        evidence: id of the event that links it to the tree, when it is not a descendant.
        """
        stack, first = [key], True
        while stack:
            proc = self.procs[stack.pop()]
            if proc["scope"]:
                continue
            proc["scope"], proc["via"] = True, via if first else "child"
            proc["link"] = evidence if first else None
            first = False
            stack += proc["children"]

    def process_of(self, event):
        return self.procs.get(self.by_pid.get(event.get("pid")))

    # ---- feeding -----------------------------------------------------------------------------

    def feed(self, events):
        """Check a batch. Returns the ids of rules whose evidence changed."""
        changed = set()
        files_touched = False
        for event in events:
            self.last_ts = event.get("ts") or self.last_ts
            files_touched |= event["kind"] in FILE_KINDS
            for found in self._check(event):
                rule_id, evidence = found if isinstance(found, tuple) else (found, event["id"])
                ids = self.matches.setdefault(rule_id, [])
                if len(ids) < MAX_EVIDENCE and evidence not in ids:
                    ids.append(evidence)
                    changed.add(rule_id)
        if files_touched:
            changed |= self._folder_rules()
        return changed

    def verdict(self):
        return verdict_of(self.matches)

    def _attribute(self, event, proc):
        if proc:
            self.owner[event["id"]] = proc["key"]
            self.in_tree[event["id"]] = proc["scope"]

    def _check(self, event):
        kind, data = event["kind"], event.get("data") or {}
        if kind == "sample_start":
            self.sample_event, self.sample_pid = event, event.get("pid")
            self.test_folder = data.get("workdir") or self.test_folder
            for proc in self.procs.values():  # Sysmon's record came first: adopt it now
                if self.root is None and proc["pid"] == self.sample_pid and proc["new"]:
                    self.root = proc["key"]
                    self._join(proc["key"], "sample")
            return
        if kind == "sample_exit":
            self.exits.append(event)
            return
        if kind == "sample_error":
            self.errors.append(event)
            return
        if kind == "baseline_file":
            self.baseline.append(event)
            return
        if kind == "fs_change":
            self.changes.append(event)
            return
        if kind in FAKE_KINDS:
            self.fake_events[event["id"]] = event
            if kind == "fake_dns":
                return  # asked by Windows' DNS service for a program; Sysmon's dns_query names the program
            port = data.get("src_port")
            proc = self._port_owner(port, event)
            if proc is None:
                self.waiting.setdefault(port, []).append(event)
                return
            yield from self._fake(event, proc)
            return
        if kind == "process_start":
            proc, parent = self._start(event)
            self._attribute(event, proc)
            if not proc["scope"]:
                return
            command = data.get("command_line") or ""
            # Its own path does not count: a program may be called VirtualBox-Setup.exe.
            own = (self.sample_event or {}).get("image") or ""
            if VM_CHECK.search(re.sub(re.escape(own), "", command, flags=re.I) if own else command):
                self.vm_checks.append(event["id"])
                yield "vm_check"
            if any(digest in proc["hashes"] for digest in self.downloads):
                yield "run_download"
            unpacked = PYINSTALLER.search(proc["image"] or "")
            if unpacked and proc["image"][:unpacked.end()].lower() not in self.python_folders:
                yield "exe_dropped"  # a program hidden in a folder that only looks like PyInstaller's
            reader = proc["name"] in READERS and (proc["image"] or "").lower().startswith("c:\\windows\\")
            command = "" if reader else ECHO.sub("", command)
            yield from self.families.process(proc["image"], command, own)
            for pattern in LAUNCH_CMDS:
                for found in pattern.finditer(command):
                    self._note_launch(found.group(1), event["id"])
            if TAMPER_CMD.search(command):
                yield "tampering"
            # A shell the sample starts, not the console the user ran the sample from.
            if proc["name"] in SHELLS and parent and parent["scope"]:
                yield "shell"
            if (proc["name"] == "schtasks.exe" and SCHTASKS_CMD.search(command)) or TASK_CMD.search(command):
                yield "scheduled_task"
            if SHADOW_CMD.search(command):
                yield "shadow_delete"
            if DEFENDER_CMD.search(command):
                yield "defender"
            return
        if kind == "sensor_status":
            proc = self.process_of(event)
            self._attribute(event, proc)
            in_tree = bool(proc and proc["scope"])
            # Windows' own processes open the agent too; only the sample's tree doing it counts.
            if in_tree or data.get("what") != "agent_accessed":
                self.sensor_events.append(event)
            if in_tree:
                try:
                    rights = int(data.get("access") or "0", 16)
                except ValueError:
                    rights = AGENT_CHANGE
                read_only = data.get("what") == "agent_accessed" and not rights & AGENT_CHANGE
                yield "agent_read" if read_only else "tampering"
            return
        if kind == "process_end":
            proc = self.procs.get(data.get("guid")) or self.process_of(event)
            if proc and not proc["ended"]:
                proc["ended"], proc["end_id"] = event["ts"] or True, event["id"]
            self._attribute(event, proc)
            return
        proc = self.process_of(event)
        self._attribute(event, proc)
        if kind == "net_connect" and proc and data.get("src_port") is not None:
            self.ports.setdefault(data["src_port"], []).append((proc, when(event)))
            for waiting in self.waiting.pop(data["src_port"], []):
                for rule_id in self._fake(waiting, proc):
                    yield rule_id, waiting["id"]
        if kind in ("file_access", "file_create", "file_delete") and self._in_folder(data.get("path")):
            self.accesses.setdefault((data.get("path") or "").lower(), []).append(event)
        if not proc or not proc["scope"]:
            return
        if kind == "reg_value" and data.get("action") == "SetValue" and RUN_KEY.search(data.get("key") or ""):
            yield "run_key"
        if kind in ("reg_key", "reg_value") and data.get("action") != "CreateKey" and DEFENDER_KEY.search(data.get("key") or ""):
            yield "defender"
        if kind == "reg_value" and data.get("action") == "SetValue":
            key = data.get("key") or ""
            yield from self.families.value_set(key, data.get("value"))
            if SERVICE_IMAGE.search(key) or RUN_KEY.search(key):
                self._note_launch(data.get("value"), event["id"])
        if kind == "file_create":
            path = data.get("path") or ""
            if DROPPED.search(path) and DROP_FOLDER.search(path) and not PYINSTALLER.search(path):
                yield "exe_dropped"
            yield from self.families.file_created(path, (self.sample_event or {}).get("image"))
            if STARTUP_FOLDER.search(path):
                yield "startup_folder"
            unpacked = PYINSTALLER.search(path)
            if unpacked and re.search(r"\\python3\d*\.dll$", path, re.I):
                self.python_folders.add(path[:unpacked.end()].lower())
            if LAUNCHABLE.search(path):
                self.written[path.lower()] = event["id"]
        if kind == "file_delete":
            yield from self.families.file_deleted(data.get("path") or "", (self.sample_event or {}).get("image"))
        if kind == "remote_thread" and data.get("target_pid") != event.get("pid"):
            target = self.procs.get(self.by_pid.get(data.get("target_pid")))
            if target and not target["scope"]:
                self._join(target["key"], f"injected by {proc['name']} (PID {proc['pid']})", event["id"])
            yield "injection"
        if kind == "dns_query" and data.get("query"):
            if families.MINING_SERVER.search(data["query"]):
                yield "miner"
            if str(data.get("status")) == DNS_TIMEOUT:
                self.unanswered.append(event["id"])
            yield "network"
        if kind == "net_connect" and data.get("initiated", True) and is_internet(data.get("dst_ip")):
            yield "network"

    # ---- the fake internet --------------------------------------------------------------------

    def _port_owner(self, port, event):
        """The process whose Sysmon connection used this source port closest in time, or None."""
        moment, best, best_gap = when(event), None, None
        for proc, seen in self.ports.get(port, ()):
            gap = abs((moment - seen).total_seconds()) if moment and seen else PORT_SECONDS
            if gap <= PORT_SECONDS and (best_gap is None or gap < best_gap):
                best, best_gap = proc, gap
        return best

    def _fake(self, event, proc):
        """Rules for one fake-internet request whose process is known."""
        self._attribute(event, proc)
        if not proc["scope"]:
            return
        data, kind = event["data"], event["kind"]
        yield "network"
        if kind == "fake_http":
            if data.get("served") in ("program", "script"):
                self.downloads[data.get("served_sha256")] = event["id"]
                yield "download"
            if (data.get("method") or "").upper() in ("POST", "PUT") and (data.get("body_size") or 0) > UPLOAD_BYTES:
                yield "upload"
        if kind == "fake_tcp" and (data.get("size") or 0) > UPLOAD_BYTES:
            yield "upload"
        sent = {data.get("body_sha256"), data.get("sha256")} | set((data.get("part_sha256") or "").split(","))
        folder = {(b["data"].get("sha256") or "").lower() for b in self.baseline} - {"", EMPTY_SHA256}
        if sent & folder:
            yield "exfil"

    def requests(self):
        """Fake-internet requests, each with its process when known: for the report."""
        result = []
        for key in sorted(self.fake_events):
            event = self.fake_events[key]
            proc = self.procs.get(self.owner.get(event["id"]))
            result.append({"event": event, "process": proc, "in_tree": bool(self.in_tree.get(event["id"]))})
        return result

    # ---- the test folder ---------------------------------------------------------------------

    def _in_folder(self, path):
        if not path:
            return False
        if not self.test_folder:
            return False
        return (path.lower() + "\\").startswith(self.test_folder.rstrip("\\").lower() + "\\")

    def folder_changes(self):
        """Every change in the test folder, with the process that made it, when one can be named.

        The folder watcher gives the exact change but no process. The process comes from the
        closest event within MATCH_SECONDS that names one: a Security 4663 audit event with the
        right access on the same file (for a rename, on the old name), or Sysmon's file
        created/deleted event.
        """
        folders = set()
        for item in self.changes + self.baseline:
            path = (item["data"].get("path") or "").lower()
            while "\\" in path:
                path = path.rsplit("\\", 1)[0]
                folders.add(path)
        result = []
        for change in self.changes:
            data = change["data"]
            action = data.get("action")
            path = data.get("path") or ""
            if action in ("overflow", "watcher_error") or path.lower() in folders:
                continue  # a folder's own "modified" just says something inside it changed
            target = (data.get("old_path") if action == "renamed" else path) or ""
            best, best_gap = None, None
            moment = when(change)
            for access in self.accesses.get(target.lower(), ()):  # only events on the same file
                if not self._fits(action, access):
                    continue
                other = when(access)
                gap = abs((other - moment).total_seconds()) if other and moment else None
                if gap is None or gap > MATCH_SECONDS:
                    continue
                if best_gap is None or gap < best_gap:
                    best, best_gap = access, gap
            proc = self.procs.get(self.owner.get(best["id"])) if best else None
            result.append({
                "event_id": change["id"], "ts": change["ts"], "action": action, "path": path,
                "old_path": data.get("old_path"), "evidence_id": best["id"] if best else None,
                "pid": best["pid"] if best else None, "image": best["image"] if best else None,
                "process": proc["key"] if proc else None,
                # A process whose start was never recorded has no known parents: not "outside", unknown.
                "attribution": ("unknown" if not proc else
                                "sample" if self.in_tree.get(best["id"]) else "outside"),
            })
        return result

    @staticmethod
    def _fits(action, access):
        kind, rights = access["kind"], set((access["data"].get("access") or "").split(","))
        if action in ("renamed", "removed"):
            return kind == "file_delete" or (kind == "file_access" and "delete" in rights)
        if action == "added":
            return kind == "file_create" or (kind == "file_access" and rights & {"write", "append"})
        if action == "modified":
            return kind == "file_create" or (kind == "file_access" and rights & {"write", "append", "write_attributes"})
        return False

    def _originals(self, attribution, changes=None):
        """Changes to files that were there before the program made them: action → {file: [changes]}.

        A program's own new files do not count, whatever it does with them. A file whose name is
        in use again afterwards was replaced, which is how many programs save: that is "modified".
        """
        made, came_from, gone, back = set(), {}, set(), set()
        groups = {"renamed": {}, "removed": {}, "modified": {}}
        for change in self.folder_changes() if changes is None else changes:
            action, path = change["action"], (change["path"] or "").lower()
            source = (change["old_path"] or path).lower() if action == "renamed" else path
            if action == "added":
                if path in gone:
                    back.add(path)
                else:
                    made.add(path)
                continue
            own = source in made
            original = came_from.get(source, source)
            if not own and action in groups and change["attribution"] == attribution:
                groups[action].setdefault(original, []).append(change)
            if action == "renamed":
                made.discard(source)
                came_from.pop(source, None)
                if not own:
                    gone.add(source)
                if path in gone:
                    back.add(path)
                elif own:
                    made.add(path)
                if not own:
                    came_from[path] = original
            elif action == "removed":
                made.discard(source)
                if not own:
                    gone.add(source)
        for action in ("renamed", "removed"):
            for path in back & set(groups[action]):
                groups["modified"].setdefault(path, []).extend(groups[action].pop(path))
        return groups

    def blind_spots(self, analysis):
        """Why seeing nothing does not mean there was nothing, one sentence each."""
        spots = []
        changes = self.folder_changes()
        if any(c["data"].get("action") in ("overflow", "watcher_error") for c in self.changes):
            spots.append("some changes in the test folder were lost, because there were too many at once")
        nobody = self._originals("unknown", changes)
        if is_mass(len(set().union(*nobody.values())), len(self.baseline)):
            spots.append("many files of the test folder were changed by a process that could not be identified")
        if self.unanswered and analysis.get("fake_net", 1):
            spots.append("the program looked up a domain and no server answered "
                         f"(#{', #'.join(str(i) for i in self.unanswered[:5])}), so what it does online was not seen. "
                         "Run guest-setup\\network.ps1 in the VM")
        return spots

    def _folder_rules(self):
        changes = self.folder_changes()
        mine = [c for c in changes if c["attribution"] == "sample"]
        files = len(self.baseline)
        by_action = self._originals("sample", changes)
        added = {}
        for change in mine:
            if change["action"] in ("added", "renamed"):
                added.setdefault(change["path"].lower(), []).append(change)
        found = {}

        def evidence(groups):
            ids = []
            for group in groups.values():
                for c in group:
                    ids += [c["event_id"]] + ([c["evidence_id"]] if c["evidence_id"] else [])
            return sorted(set(ids))[:MAX_EVIDENCE]

        # Ransomware gives files a new extension; a photo or document organizer keeps it. Only the last
        # name counts, so a rename through a temporary name and back is judged by its result.
        renamed = by_action["renamed"]
        new_kind = {original: group for original, group in renamed.items()
                    if extension(group[-1]["path"]) != extension(original)}
        for groups, rule in ((new_kind, "mass_rename"), (by_action["removed"], "mass_delete"),
                             (by_action["modified"], "mass_modify")):
            if is_mass(len(groups), files):
                found[rule] = evidence(groups)
        if "mass_rename" not in found and is_mass(len(renamed), files):
            found["mass_rename_same_ext"] = evidence(renamed)
        harmed = {**new_kind, **by_action["removed"]}
        if not {"mass_rename", "mass_delete"} & set(found):
            touched = harmed if "mass_rename_same_ext" in found else {**renamed, **harmed}
            if is_mass(len(harmed), files):  # neither kind alone, but both together
                found["mass_delete"] = evidence(harmed)
            elif len(touched) >= SEVERAL_COUNT:
                found["several_changed"] = evidence(touched)
        notes = {k: v for k, v in added.items()
                 if RANSOM_NOTE.search(k) or (found and MAYBE_NOTE.search(base_name(k)))}
        if notes:
            found["ransom_note"] = evidence(notes)
        if mine and not found:
            found["folder_changes"] = sorted({c["event_id"] for c in mine})[:MAX_EVIDENCE]
        changed = set()
        for rule in ("mass_rename", "mass_delete", "mass_modify", "mass_rename_same_ext", "several_changed",
                     "ransom_note", "folder_changes"):
            if found.get(rule) != self.matches.get(rule):
                changed.add(rule)
                if rule in found:
                    self.matches[rule] = found[rule]
                else:
                    self.matches.pop(rule, None)
        return changed

    # ---- relationships -----------------------------------------------------------------------

    def relation(self, proc, event_id=None, gap=False):
        """A process' relationship to the sample: (name, why, id of the linking event or None).

        Sample, Descendant (parent links lead to the sample), Linked (it joined the tree by the evidence
        of one event, or descends from a process that did), Unrelated or Unknown. event_id: judge the
        process at that event, because an injected process only belongs to the tree from the injection
        on. gap: some events are missing, so the lack of a link proves nothing.
        """
        if not proc:
            return "Unknown", "no recorded event names the process", None
        if proc["key"] == self.root:
            return "Sample", "the agent started it", None
        head, seen = proc, set()
        while head and head["scope"] and head["via"] == "child" and head["key"] not in seen:
            seen.add(head["key"])
            head = self.procs.get(head["parent"])
        if head and head["key"] == self.root:
            return "Descendant", "its chain of parents leads to the sample", None
        link = None
        if head and head["scope"]:
            link = head["link"]
            if not (event_id is not None and link is not None and event_id < link):
                who = "" if head is proc else f"it descends from {head['name']} (PID {head['pid']}), which was "
                return "Linked", who + head["via"], link
        later = f"; it joined the sample's tree later, by #{link}" if link is not None else ""
        if gap:
            return "Unknown", "no link to the sample was recorded, but some events are missing" + later, None
        if proc["new"] and proc["parent"] not in self.procs:
            return "Unknown", "its parent process was never recorded" + later, None
        return "Unrelated", "no parent link, launch or injection connects it to the sample's tree" + later, None

    def chain(self, proc, gap=False):
        """From a process up to the sample, or as far up as is known: one entry per process.

        "how" says how the process above it (the next entry) started or reached it.
        """
        steps, seen = [], set()
        while proc and proc["key"] not in seen and len(steps) < 32:
            seen.add(proc["key"])
            step = {"name": proc["name"], "pid": proc["pid"], "guid": proc["guid"],
                    "start_event": proc["start_id"], "relationship": self.relation(proc, gap=gap)[0], "how": None}
            steps.append(step)
            if proc["key"] == self.root:
                break
            parent = self.procs.get(proc["parent"])
            if proc["scope"] and proc["via"] != "child":
                step["how"] = proc["via"]
                parent = self.procs.get(self.owner.get(proc["link"]))
                if parent is proc:  # WMI: which process asked for it is not recorded
                    parent = None
            elif parent:
                step["how"] = "child"
            proc = parent
        return steps

    # ---- end of the run ----------------------------------------------------------------------

    def tree(self):
        return [p for p in self.procs.values() if p["scope"]]

    def sensor_problems(self):
        """Sentences about the monitoring being disturbed, from the agent's sensor_status events."""
        texts = {"sysmon_stopped": "Sysmon stopped running in the VM",
                 "sysmon_state": "Sysmon's service changed state",
                 "sysmon_config_changed": "Sysmon's settings were changed",
                 "security_log_cleared": "the Windows Security log was cleared",
                 "agent_accessed": "a process of the sample opened the sandbox agent with rights to read "
                                   "its memory or stop it",
                 "fake_internet_limit": "the sample made more requests to the fake internet than the "
                                        "sandbox keeps; the rest were answered but not recorded",
                 "events_lost": "some events from the VM never arrived",
                 "events_limit_reached": "the VM sent more events than the sandbox keeps for one analysis; "
                                         "the rest were dropped"}
        return [f"{texts.get(e['data'].get('what'), e['data'].get('what') or 'a sensor problem')} "
                f"(#{e['id']}, {e['ts']})" for e in self.sensor_events]

    def run_status(self):
        """Has the sample finished? 'finished' needs the root seen and every tree process ended."""
        tree = self.tree()
        running = [p for p in tree if not p["ended"]]
        if self.errors:
            return {"state": "failed", "running": []}
        if not self.root:
            return {"state": "not_started" if not self.sample_event else "starting", "running": []}
        return {"state": "running" if running else "finished", "running": running}


class Detector:
    """Runs the rules on each stored batch and keeps the database's detections and verdict current."""

    def __init__(self, db):
        self.db = db
        self.engines = {}
        self.lock = threading.Lock()

    def forget(self, analysis_id):
        with self.lock:
            self.engines.pop(analysis_id, None)

    def feed(self, analysis_id, stored):
        """Returns the analysis' detections and verdict if they changed, else None."""
        with self.lock:
            engine = self.engines.get(analysis_id)
            if engine is None:
                # First batch since the host started: replay everything stored so far,
                # which includes this batch.
                engine = self.engines[analysis_id] = engine_for(self.db, analysis_id, replay=False)
                changed = engine.feed(self.db.get_events(analysis_id))
            else:
                changed = engine.feed(stored)
            if not changed:
                return None
            for rule_id in changed:
                rule = RULES[rule_id]
                if rule_id in engine.matches:
                    self.db.save_detection(analysis_id, rule.id, rule.severity, rule.title, rule.mitre,
                                           engine.matches[rule_id])
                else:
                    self.db.delete_detection(analysis_id, rule_id)
            self.db.set_verdict(analysis_id, engine.verdict())
            return {"detections": detections_for(self.db, analysis_id), "verdict": engine.verdict()}


def engine_for(db, analysis_id, replay=True):
    """A fresh engine for an analysis, fed with everything stored if replay is set."""
    analysis = db.get_analysis(analysis_id) or {}
    engine = Engine(sample_mode=bool(analysis.get("sha256")))
    engine.test_folder = analysis.get("test_folder")
    if replay:
        engine.feed(counted_events(analysis, db.get_events(analysis_id)))
    return engine


def counted_events(analysis, events):
    """The events that count: all, or those from before the user stopped the scan."""
    detail = analysis.get("end_detail") or {}
    if isinstance(detail, str):
        detail = json.loads(detail)
    last = detail.get("stopped_after_event")
    return events if last is None else [e for e in events if e["id"] <= last]


def save_detections(db, analysis_id, engine):
    """Make the stored detections exactly those of this engine."""
    for row in db.get_detections(analysis_id):
        if row["rule_id"] not in engine.matches:
            db.delete_detection(analysis_id, row["rule_id"])
    for rule_id, ids in engine.matches.items():
        rule = RULES[rule_id]
        db.save_detection(analysis_id, rule.id, rule.severity, rule.title, rule.mitre, ids)


SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, INFO: 2}


def detections_for(db, analysis_id):
    """Stored detections, worst first, with the rule's one-line explanation."""
    order = list(RULES)
    rows = db.get_detections(analysis_id)
    for row in rows:
        row["why"] = RULES[row["rule_id"]].why if row["rule_id"] in RULES else ""
    return sorted(rows, key=lambda r: (SEVERITY_ORDER.get(r["severity"], 3),
                                       order.index(r["rule_id"]) if r["rule_id"] in RULES else len(order)))


def outside_activity(engine):
    """Test-folder changes made by processes outside the sample's tree, grouped by process."""
    groups = Counter()
    ids = {}
    for change in engine.folder_changes():
        if change["attribution"] != "outside":
            continue
        key = (change["pid"], change["image"])
        groups[(key, change["action"])] += 1
        ids.setdefault(key, []).append(change["event_id"])
    return groups, ids
