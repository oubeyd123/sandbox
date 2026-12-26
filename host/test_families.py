"""Labelled programs for every main malware family, with harmless look-alikes.

Everything here is only text: made-up event records given to the rules. Nothing is run.
Same idea as test_quality.py: add a wrong verdict here first, then change the rules.
"""

import unittest

from test_quality import FOLDER, SAMPLE, TEMP, verdict

SOFTWARE = r"HKLM\SOFTWARE\Microsoft"
POLICIES = r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Policies\System"
HOME = r"C:\Users\test"
ON, OFF = "DWORD (0x00000001)", "DWORD (0x00000000)"


def deletes(p, folder, count, own=False):
    for i in range(count):
        path = rf"{folder}\w{i}.docx"
        if own:
            p.create(path)
        p.add("file_delete", 100, SAMPLE, path=path)


def runs(p, *commands):
    for command in commands:
        p.run(command)


# These must be called malicious.
MALICIOUS = {
    "stealer: copies the Windows password store": lambda p: p.run(r"reg save hklm\sam C:\x\s.hiv"),
    "stealer: copies the browser's password file": lambda p: p.create(TEMP + r"\Login Data"),
    "backdoor: adds an administrator": lambda p: runs(p, "net user helper Pass1 /add",
                                                      "net localgroup administrators helper /add"),
    "trojan: switches the firewall off": lambda p: p.run("netsh advfirewall set allprofiles state off"),
    "trojan: switches User Account Control off": lambda p: p.key(POLICIES + r"\EnableLUA", value=OFF),
    "trojan: blocks the Task Manager": lambda p: p.key(POLICIES + r"\DisableTaskMgr", value=ON),
    "trojan: replaces the Windows shell": lambda p: p.key(
        SOFTWARE + r"\Windows NT\CurrentVersion\Winlogon\Shell", value=r"explorer.exe, C:\x\a.exe"),
    "trojan: takes over another program's start": lambda p: p.key(
        SOFTWARE + r"\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger", value="cmd.exe"),
    "trojan: pretends to be svchost.exe": lambda p: p.create(r"C:\Users\Public\svchost.exe").run(
        "svchost.exe", r"C:\Users\Public\svchost.exe"),
    "worm: autorun on another drive": lambda p: p.create(r"E:\autorun.inf").create(r"E:\s.exe"),
    "miner: joins a mining pool": lambda p: p.run("svc -o stratum+tcp://pool.example:3333 -u w", TEMP + r"\svc.exe"),
    "wiper: formats a drive": lambda p: p.run("format d: /y /q"),
    "wiper: deletes the user's documents": lambda p: deletes(p, HOME + r"\Documents", 12),
    "ransomware: stops Windows repairing itself": lambda p: p.run("bcdedit /set {default} recoveryenabled no"),
    # Second round, written after the rules to try to break them.
    "backdoor: adds a user, full path in quotes": lambda p: p.run(
        r'"C:\Windows\System32\net.exe" user "bob" pw /add', r"C:\Windows\System32\net.exe"),
    "stealer: password store through a shell": lambda p: p.run(r'cmd /c "REG SAVE HKLM\SYSTEM C:\x\y"'),
    "wiper: empties a whole drive": lambda p: p.run(r"cmd /c rd /s /q D:\\"[:-1]),
    "wiper: empties a whole drive, other order": lambda p: p.run(r"cmd /c del /f /s /q D:\*.*"),
    "wiper: quick format through a shell": lambda p: p.run("cmd /c format.com E: /q"),
    "ransomware: replaces documents outside the test folder": lambda p: [
        p.create(HOME + rf"\Documents\w{i}.docx.locked").add("file_delete", 100, SAMPLE,
                                                             path=HOME + rf"\Documents\w{i}.docx") for i in range(12)],
    "miner: looks up a mining pool": lambda p: p.add("dns_query", 100, SAMPLE, query="pool.supportxmr.com", status="0"),
    "trojan: three medium things together": lambda p: p.run("netsh wlan show profile name=Home key=clear").create(
        r"C:\Windows\System32\drivers\etc\hosts").create(HOME + r"\Desktop\photo.jpg.exe"),
    "drops itself in AppData and starts at login": lambda p: p.create(
        HOME + r"\AppData\Local\Programs\App\s.exe").key(
        r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\App"),
}

# These must at least be suspicious: harmless programs do them too, but rarely.
SUSPICIOUS = {
    "stealer: shows Wi-Fi passwords": lambda p: p.run("netsh wlan show profile name=Home key=clear"),
    "backdoor: installs a service": lambda p: p.run(r"sc create upd binPath= C:\x\u.exe start= auto"),
    "trojan: makes a program that looks like a PDF": lambda p: p.create(HOME + r"\Desktop\invoice.pdf.exe"),
    "fileless: PowerShell with a hidden window and encoded text": lambda p: p.run(
        "powershell -w hidden -enc AAAAAAAAAAAAAAAAAAAAAAAA"),
    "worm: copies itself into many folders": lambda p: p.create(HOME + r"\Music\s.exe").create(
        HOME + r"\Videos\s.exe").create(r"C:\Users\Public\Documents\s.exe"),
    "adware: changes the browser's proxy": lambda p: p.key(
        r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Internet Settings\AutoConfigURL", value="http://x.example/p"),
    "adware: forces a browser extension": lambda p: p.key(
        r"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist\1"),
    "trojan: redirects websites in the hosts file": lambda p: p.create(r"C:\Windows\System32\drivers\etc\hosts"),
    "trojan: trusts its own certificate": lambda p: p.run("certutil -addstore root my.cer"),
    "deletes itself after running": lambda p: p.run(f'cmd /c ping -n 3 127.0.0.1 & del "{SAMPLE}"'),
    "process bomb": lambda p: runs(p, *["s.exe"] * 60),
    "spy: studies the PC in detail": lambda p: runs(p, "whoami /all", "systeminfo", "ipconfig /all", "net user",
                                                    "netstat -ano", "tasklist /v", "arp -a"),
    "forces a shutdown": lambda p: p.run("shutdown /s /f /t 0"),
    # Second round.
    "deletes itself directly": lambda p: p.add("file_delete", 100, SAMPLE, path=SAMPLE),
    "restarts with PowerShell": lambda p: p.run("powershell Restart-Computer -Force"),
    "installs a service through the registry": lambda p: p.key(
        r"HKLM\System\CurrentControlSet\Services\Upd\ImagePath", value=r"C:\x\u.exe"),
    "trusts a certificate, with an option first": lambda p: p.run("certutil -addstore -f Root my.cer"),
    "disguised with many spaces": lambda p: p.create(HOME + r"\Desktop\cv.docx          .scr"),
}

HARMLESS = {
    "shows its own network settings": lambda p: runs(p, "ipconfig", "whoami", "systeminfo"),
    "lists the users": lambda p: p.run("net user"),
    "lists the Wi-Fi names, no passwords": lambda p: p.run("netsh wlan show profiles"),
    "reads a registry value": lambda p: p.run(r"reg query HKLM\SOFTWARE\Microsoft"),
    "asks for a service's state": lambda p: p.run("sc query spooler"),
    "looks at the firewall": lambda p: p.run("netsh advfirewall show allprofiles"),
    "runs a normal PowerShell command": lambda p: p.run('powershell -NoProfile -Command "Get-Date"'),
    "PowerShell with an encoding option": lambda p: p.run('powershell "Get-Content a.txt -Encoding UTF8"'),
    "computes a file's hash": lambda p: p.run("certutil -hashfile a.txt SHA256"),
    "starts the real svchost.exe": lambda p: p.run("svchost.exe -k x"),
    "opens Explorer": lambda p: p.run(r"explorer.exe C:\TestData", r"C:\Windows\explorer.exe"),
    "saves documents": lambda p: p.create(HOME + r"\Desktop\invoice.pdf").create(HOME + r"\Desktop\report.v2.docx"),
    "a script called format": lambda p: p.run("python format.py d:", r"C:\Python\python.exe"),
    "deletes its own files in Documents": lambda p: deletes(p, HOME + r"\Documents", 12, own=True),
    "clears its cache": lambda p: deletes(p, HOME + r"\AppData\Local\App\Cache", 40),
    "saves its settings in the registry": lambda p: p.key(r"HKU\S-1\Software\MyApp\Shell", value="blue"),
    "a build tool starts 25 helpers": lambda p: [p.run("cc.exe -c a.c", r"C:\tools\cc.exe") for _ in range(25)],
    "cancels a shutdown": lambda p: p.run("shutdown /a"),
    "pings a server": lambda p: p.run("ping -n 3 127.0.0.1"),
    "saves a file called hosts": lambda p: p.create(FOLDER + r"\hosts"),
    # Second round.
    "deletes one folder on a drive": lambda p: p.run(r"cmd /c rd /s /q D:\project\build"),
    "deletes temporary files on C:": lambda p: p.run(r"cmd /c del /s /q C:\project\*.tmp"),
    "has its own built-in browser": lambda p: p.create(HOME + r"\AppData\Local\App\WebView\Default\Login Data"),
    "Windows remembers an opened document": lambda p: p.create(
        HOME + r"\AppData\Roaming\Microsoft\Windows\Recent\invoice.pdf.lnk"),
    "PowerShell with a policy option": lambda p: p.run(
        r"powershell -ExecutionPolicy Bypass -File C:\project\averylongscriptnamehere.ps1"),
    "keeps User Account Control on": lambda p: p.key(POLICIES + r"\EnableLUA", value=ON),
    "allows the Task Manager": lambda p: p.key(POLICIES + r"\DisableTaskMgr", value=OFF),
    "switches the proxy off": lambda p: p.key(
        r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer", value=""),
    "shows help for shutdown": lambda p: p.run("shutdown /?"),
    "connects a network drive": lambda p: p.run(r"net use Z: \\server\share"),
    "a file name with the word format": lambda p: p.run(r"tool.exe --format c:\out\a.txt", r"C:\tools\tool.exe"),
    "deletes 5 old documents": lambda p: deletes(p, HOME + r"\Documents", 5),
    "adds a user interface called user": lambda p: p.run("tool.exe user /add", r"C:\tools\tool.exe"),
    "copies itself to one install folder": lambda p: p.create(r"C:\Program Files\App\s.exe"),
}


class FamilyTest(unittest.TestCase):
    def check(self, cases, allowed):
        for name, case in cases.items():
            with self.subTest(name):
                result, engine = verdict(case)
                self.assertIn(result, allowed, dict(engine.matches))

    def test_malicious(self):
        self.check(MALICIOUS, {"malicious"})

    def test_suspicious(self):
        self.check(SUSPICIOUS, {"suspicious", "malicious"})

    def test_harmless(self):
        self.check(HARMLESS, {"clean"})


if __name__ == "__main__":
    unittest.main()
