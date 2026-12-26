"""What each malware family does that Fennec can see: tables of text patterns, used by rules.py.

Only the sample's process tree is checked, and only by comparing text. Each row should name
something harmless programs hardly ever do; test_families.py holds a look-alike for most rows.
Tests: test_families.py (labelled programs) and test_rules.py (speed on crafted text).
"""

import re

HIGH, MEDIUM = "high", "medium"

# id, title, severity, MITRE ATT&CK technique, one line for the report
RULES = [
    ("credential_theft", "Password theft", HIGH, "T1003",
     "Copied the place where Windows or a browser keeps its passwords."),
    ("new_account", "Adds a user or an administrator", HIGH, "T1136.001",
     "Created a Windows account or gave one administrator rights, a common way to come back later."),
    ("security_off", "Windows protection switched off", HIGH, "T1562",
     "Switched off the firewall, User Account Control or another protection, or blocked the tools to notice it."),
    ("hijack", "Hijacks how Windows starts programs", HIGH, "T1546",
     "Changed the settings that decide what Windows runs at sign-in or instead of another program."),
    ("masquerade", "Pretends to be part of Windows", HIGH, "T1036.005",
     "Used the name of a Windows program outside the Windows folder."),
    ("drive_spread", "Spreads to other drives", HIGH, "T1091",
     "Wrote an autorun file to another drive, as worms do."),
    ("miner", "Mines cryptocurrency", HIGH, "T1496", "Used the commands or servers of cryptocurrency miners."),
    ("disk_wipe", "Wipes a drive", HIGH, "T1561", "Tried to format a drive or delete everything on it."),
    ("user_files", "Deletes the user's files", HIGH, "T1485",
     "Deleted many files it had not made from the user's own folders."),
    ("service_install", "Installs a service", MEDIUM, "T1543.003",
     "Installed a Windows service, which starts again with every restart."),
    ("wifi_passwords", "Reads Wi-Fi passwords", MEDIUM, "T1552", "Asked Windows to show saved Wi-Fi passwords."),
    ("hidden_script", "Hidden or remote script", MEDIUM, "T1059",
     "Ran encoded commands, or used a Windows tool to fetch or unpack a program."),
    ("disguised_file", "Disguised program", MEDIUM, "T1036.007",
     "Made a program whose name looks like a document."),
    ("self_copy", "Copies itself to several folders", MEDIUM, "T1080", "Put copies of itself in three or more folders."),
    ("self_delete", "Deletes itself", MEDIUM, "T1070.004", "Tried to delete its own program file."),
    ("browser_hijack", "Changes the browser", MEDIUM, "T1112",
     "Changed the proxy, or forced a browser extension."),
    ("site_redirect", "Redirects websites", MEDIUM, "T1565.001", "Changed the hosts file, which decides where addresses lead."),
    ("trust_change", "Trusts a new certificate", MEDIUM, "T1553.004",
     "Added a root certificate, which lets it read or fake secure connections."),
    ("recon", "Studies the PC", MEDIUM, "T1082", "Ran many different commands that describe the PC, its users and its network."),
    ("process_flood", "Starts very many processes", MEDIUM, "T1499", "Started 50 or more processes."),
    ("forced_shutdown", "Shuts Windows down", MEDIUM, "T1529", "Told Windows to shut down or restart."),
]

ANY = r"[^\r\n]{0,300}?"  # bounded, so a crafted 32 KB command line stays fast
START = r"(?:^|[\\/&|\"]|\s)"

# Matched against a command line, after "echo ..." and text viewers have been taken out.
COMMANDS = [(rule, re.compile(pattern, re.I)) for rule, pattern in [
    ("credential_theft", r"\breg(\.exe)?\"?\s+save\s+\"?(hklm|hkey_local_machine)\\(sam|security|system)\b"),
    ("credential_theft", rf"\b(procdump|comsvcs){ANY}\b(lsass|minidump)\b"),
    ("new_account", rf"\bnet1?(\.exe)?\"?\s+user\s+[^\s/]{ANY}/add\b"),
    ("new_account", rf"\bnet1?(\.exe)?\"?\s+localgroup\s{ANY}/add\b"),
    ("new_account", r"\b(New-LocalUser|Add-LocalGroupMember)\b"),
    ("security_off", rf"\bnetsh(\.exe)?\"?\s+advfirewall\s+set\s{ANY}\bstate\s+off\b"),
    ("security_off", r"\bnetsh(\.exe)?\"?\s+firewall\s+set\s+opmode\s+(mode=)?disable"),
    ("security_off", rf"\bSet-NetFirewallProfile\b{ANY}-Enabled\s+(\$?false|0)\b"),
    ("security_off", r"\b(sc|net1?)(\.exe)?\"?\s+(stop|delete|config)\s+\"?(wscsvc|mpssvc|securityhealthservice|sense)\b"),
    ("shadow_delete", rf"\bbcdedit(\.exe)?\b{ANY}\b(recoveryenabled\s+(no|off)|bootstatuspolicy\s+ignoreallfailures)\b"),
    ("shadow_delete", r"\bwbadmin(\.exe)?\"?\s+delete\s+(catalog|backup|systemstatebackup)\b"),
    ("shadow_delete", r"\breagentc(\.exe)?\"?\s+/disable\b"),
    ("miner", r"\bstratum\+(tcp|ssl)://|--donate-level\b|\bxmrig\b"),
    ("disk_wipe", rf"{START}format(\.com)?\"?\s+[a-z]:(?!\\)"),
    ("disk_wipe", r"\b(Format-Volume|Clear-Disk)\b"),
    ("disk_wipe", rf"{START}(rd|rmdir|del|erase)\s(?=[^&|\r\n]{{0,60}}/s\b)[^&|\r\n]{{0,60}}?\b[a-z]:\\(\*(\.\*)?)?(?=[\"\s]|$)"),
    ("service_install", r"\bsc(\.exe)?\"?\s+create\s|\bNew-Service\b"),
    ("wifi_passwords", rf"\bnetsh(\.exe)?\"?\s+wlan\s{ANY}\bkey=clear\b"),
    ("hidden_script", rf"\b(powershell|pwsh)(\.exe)?\b{ANY}\s[-/]e(c|n|nc\w{{0,12}})?\s+\"?[a-z0-9+/]{{20,}}"),
    ("hidden_script", r"\bmshta(\.exe)?\"?\s+\"?(https?:|javascript:|vbscript:)"),
    ("hidden_script", rf"\bregsvr32(\.exe)?\b{ANY}/i:https?:"),
    ("hidden_script", rf"\bcertutil(\.exe)?\b{ANY}[-/](urlcache|decode|decodehex)\b"),
    ("hidden_script", r"\bbitsadmin(\.exe)?\"?\s+/transfer\b"),
    ("trust_change", rf"\bcertutil(\.exe)?\b{ANY}[-/]addstore\s+([-/]\w{{1,20}}\s+){{0,3}}\"?root\b"),
    ("forced_shutdown", r"\bshutdown(\.exe)?\"?\s(?![^&|\r\n]{0,60}[-/]a\b)[^&|\r\n]{0,60}?[-/][srpg]\b"),
    ("forced_shutdown", r"\b(Stop|Restart)-Computer\b"),
]]

ZERO, ONE = r"\(?0x0+\)?$|^0$", r"\(?0x0*1\)?$|^1$"
# Registry values the tree sets: key pattern, and a pattern the new value must match (or None).
REGISTRY = [(rule, re.compile(key, re.I), value and re.compile(value)) for rule, key, value in [
    ("security_off", r"\\Policies\\System\\EnableLUA$", ZERO),
    ("security_off", r"\\Policies\\System\\Disable(TaskMgr|RegistryTools)$", ONE),
    ("security_off", r"\\(FirewallPolicy|WindowsFirewall)\\\w+\\EnableFirewall$", ZERO),
    ("hijack", r"\\Windows NT\\CurrentVersion\\Winlogon\\(Shell|Userinit)$", None),
    ("hijack", r"\\Image File Execution Options\\[^\\]+\\Debugger$", None),
    ("hijack", r"\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs$", r"\S"),
    ("service_install", r"\\Services\\[^\\]+\\ImagePath$", None),
    ("browser_hijack", r"\\Internet Settings\\(AutoConfigURL|ProxyServer)$", r"\S"),
    ("browser_hijack", r"\\Policies\\[^\\]+\\(Chrome|Edge)\\ExtensionInstallForcelist\\", None),
    ("trust_change", r"\\SystemCertificates\\ROOT\\Certificates\\[0-9A-F]{40}\\Blob$", None),
]]

SYSTEM_NAMES = (r"(svchost|lsass|csrss|winlogon|services|smss|wininit|spoolsv|taskhostw|dllhost)\.exe$")
# Files the tree creates.
FILES = [(rule, re.compile(pattern, re.I)) for rule, pattern in [
    ("drive_spread", r"^[d-z]:\\autorun\.inf$"),
    ("site_redirect", r"^c:\\windows\\system32\\drivers\\etc\\hosts$"),
    # Windows itself makes "name.pdf.lnk" in its Recent folder for every opened document.
    ("disguised_file", r"^(?!.*\\Recent\\).*\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|mp[34])\s*\.(exe|scr|com|bat|cmd|vbs|js|lnk)$"),
    ("masquerade", r"^(?!c:\\windows\\).*\\" + SYSTEM_NAMES),
    ("credential_theft", r"\\lsass[^\\]*\.dmp$"),
    # A browser's own profile folder does not count: programs with a built-in browser have one too.
    ("credential_theft", r"^(?!.*\\(Default|Profile \d+|Guest Profile|Profiles\\[^\\]+)\\[^\\]+$).*\\(Login Data|key4\.db|logins\.json)$"),
]]
MINING_SERVER = re.compile(r"(^|\.)(minexmr|supportxmr|nanopool|nicehash|2miners|moneroocean)\.", re.I)
FAKE_SYSTEM = re.compile(r"^(?!c:\\windows\\).*\\" + SYSTEM_NAMES, re.I)
DELETE_COMMAND = re.compile(START + r"(del|erase|Remove-Item)\s", re.I)
USER_FOLDER = re.compile(r"^[a-z]:\\Users\\[^\\]+\\(Documents|Desktop|Pictures|Music|Videos|Downloads)\\", re.I)
RECON = {"whoami.exe", "systeminfo.exe", "ipconfig.exe", "net.exe", "netstat.exe", "tasklist.exe", "arp.exe",
         "quser.exe", "nltest.exe", "route.exe", "hostname.exe", "getmac.exe", "nbtstat.exe"}
RECON_COUNT, FLOOD_COUNT, COPY_COUNT, USER_FILE_COUNT = 5, 50, 3, 10


def base(path):
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


class Watcher:
    """Remembers what only means something when it adds up. One per analysis."""

    def __init__(self):
        self.started, self.recon, self.copies = 0, set(), set()
        self.created, self.deleted = set(), set()

    def process(self, image, command, own):
        """Rules for a process the tree started. command: cleaned; own: the sample's own path."""
        self.started += 1
        if self.started >= FLOOD_COUNT:
            yield "process_flood"
        if FAKE_SYSTEM.search(image or ""):
            yield "masquerade"
        if base(image) in RECON:
            self.recon.add(base(image))
            if len(self.recon) >= RECON_COUNT:
                yield "recon"
        for rule, pattern in COMMANDS:
            if pattern.search(command):
                yield rule
        if own and DELETE_COMMAND.search(command) and own.lower() in command.lower():
            yield "self_delete"

    def file_created(self, path, own):
        self.created.add(path.lower())
        for rule, pattern in FILES:
            if pattern.search(path):
                yield rule
        if own and base(path) == base(own) and path.lower() != own.lower():
            self.copies.add(path.lower().rsplit("\\", 1)[0])
            if len(self.copies) >= COPY_COUNT:
                yield "self_copy"

    def file_deleted(self, path, own):
        if own and path.lower() == own.lower():
            yield "self_delete"
        if USER_FOLDER.search(path) and path.lower() not in self.created:
            self.deleted.add(path.lower())
            if len(self.deleted) >= USER_FILE_COUNT:
                yield "user_files"

    def value_set(self, key, value):
        for rule, pattern, wanted in REGISTRY:
            if pattern.search(key) and (wanted is None or wanted.search(str(value or "").strip())):
                yield rule
