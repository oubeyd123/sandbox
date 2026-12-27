"""Labelled programs, to measure false alarms and missed threats together.

HARMLESS must never be called malicious or suspicious. THREATS must never be called clean.
Found a wrong verdict in real use? Add it here first, then change the rules: a fix for one kind
of mistake must not bring back the other.
"""

import unittest

import report
import rules

FOLDER = r"C:\TestData"
SAMPLE = r"C:\Users\Public\Downloads\s.exe"
TEMP = r"C:\Users\test\AppData\Local\Temp"
RUN = r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\App"
STARTUP = r"C:\Users\test\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
FILES = [f"{FOLDER}\\doc{i}.txt" for i in range(20)]


class Program:
    """Writes the events a program would cause. Its process is PID 100."""

    def __init__(self, image=SAMPLE):
        self.events, self.image, self.next_pid = [], image, 200
        self.add("sample_start", 100, image, workdir=FOLDER)
        for path in FILES:
            self.add("baseline_file", path=path, sha256="ab" * 32)
        self.add("process_start", 100, image, 50, guid="{100}", command_line=image)

    def add(self, kind, pid=None, image=None, ppid=None, **data):
        self.events.append({"id": len(self.events) + 1, "kind": kind, "ts": "2026-12-26T10:00:00Z", "pid": pid,
                            "ppid": ppid, "image": image, "data": data})
        return self

    def run(self, command, image=None):
        self.next_pid += 1
        image = image or r"C:\Windows\System32" + "\\" + command.split()[0].strip('"').removesuffix(".exe") + ".exe"
        return self.add("process_start", self.next_pid, image, 100, guid=f"{{{self.next_pid}}}", parent_guid="{100}",
                        command_line=command)

    def change(self, action, path, old=None, pid=100):
        self.add("fs_change", path=path, action=action, **({"old_path": old} if old else {}))
        if pid:
            self.add("file_access", pid, self.image, path=old or path,
                     access="write" if action in ("added", "modified") else "delete")
        return self

    def each(self, count, step, start=0):
        for path in FILES[start:start + count]:
            step(self, path)
        return self

    def create(self, path):
        return self.add("file_create", 100, self.image, path=path)

    def key(self, key, action="SetValue", kind="reg_value", value="x"):
        return self.add(kind, 100, self.image, action=action, key=key, value=value)


def safe_save(p, path):
    """How Office and many editors save: write a new file, then put it in the old one's place."""
    p.change("added", path + ".tmp").change("removed", path).change("renamed", path, path + ".tmp")


def backup_save(p, path):
    p.change("added", path + ".new").change("renamed", path + ".bak", path).change("renamed", path, path + ".new")
    p.change("removed", path + ".bak")


def own_temp(p, path):
    p.change("added", path + ".part").change("removed", path + ".part")


def own_rename(p, path):
    p.change("added", path + ".part").change("renamed", path + ".pdf", path + ".part")


HARMLESS = {
    "does nothing": lambda p: p,
    "creates and deletes its own temporary files": lambda p: p.each(15, own_temp),
    "exports 15 new files, each written then renamed": lambda p: p.each(15, own_rename),
    "saves two files through a temporary file": lambda p: p.each(2, safe_save),
    "renames two files": lambda p: p.each(2, lambda q, f: q.change("renamed", f + ".old", f)),
    "writes a README": lambda p: p.change("added", FOLDER + r"\README.txt"),
    "writes instructions and a restore guide": lambda p: p.change("added", FOLDER + r"\instructions.html")
                                                          .change("added", FOLDER + r"\how-to-restore-settings.txt"),
    "is called VirtualBox-Setup.exe": (r"C:\Users\Public\Downloads\VirtualBox-Setup.exe", lambda p: p),
    "prints a dangerous command": lambda p: p.run("cmd /c echo vssadmin delete shadows /all"),
    "searches a log for a dangerous command": lambda p: p.run('findstr /c:"vssadmin delete shadows" log.txt'),
    "stops its own Python helper": lambda p: p.run("taskkill /f /im python.exe"),
    "only opens a Defender registry key": lambda p: p.key(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features",
                                                          "CreateKey", "reg_key"),
    "lists the scheduled tasks": lambda p: p.run("schtasks /query"),
    # Second round, written after the first fixes to try to break them.
    "rotates its own logs": lambda p: p.change("added", FOLDER + r"\a.log").each(12, lambda q, f: q.change(
        "renamed", FOLDER + r"\a.log.1", FOLDER + r"\a.log").change("added", FOLDER + r"\a.log")),
    "renames two files and puts the names back": lambda p: p.each(2, lambda q, f: q.change("renamed", f + ".t", f)
                                                                  .change("renamed", f, f + ".t")),
    "sorts 12 new files into place, then edits them": lambda p: p.each(12, lambda q, f: q.change("added", f + ".n")
        .change("renamed", f + ".csv", f + ".n").change("modified", f + ".csv")),
    "opens a text file about shadow copies": lambda p: p.run(r'notepad "C:\docs\vssadmin delete shadows.txt"'),
    "shows a Defender question": lambda p: p.run('powershell -c "echo Set-MpPreference"'),
    "another program renames the files": lambda p: p.add("process_start", 900, r"C:\x\other.exe", 4, guid="{900}")
        .each(20, lambda q, f: q.change("renamed", f + ".x", f, pid=900)),
    "lookup answered": lambda p: p.add("dns_query", 100, SAMPLE, query="a.example", status="0"),
    "PyInstaller unpacks itself with a helper tool": lambda p: p.create(TEMP + r"\_MEI123\python312.dll")
        .create(TEMP + r"\_MEI123\ffmpeg.exe").run("ffmpeg -version", TEMP + r"\_MEI123\ffmpeg.exe"),
}

THREATS = {
    "renames every file": lambda p: p.each(20, lambda q, f: q.change("renamed", f + ".locked", f)),
    "encrypts to a copy, deletes the original": lambda p: p.each(
        20, lambda q, f: q.change("added", f + ".enc").change("removed", f)),
    "rewrites every file and leaves a readme": lambda p: p.each(20, lambda q, f: q.change("modified", f)).change(
        "added", FOLDER + r"\README.txt"),
    "replaces every file through a temporary file": lambda p: p.each(20, safe_save),
    "replaces every file, with a backup it deletes": lambda p: p.each(20, backup_save),
    "renames 6 files only, to stay under the limit": lambda p: p.each(6, lambda q, f: q.change("renamed", f + ".x", f)),
    "renames 5 and deletes 5": lambda p: p.each(5, lambda q, f: q.change("renamed", f + ".x", f)).each(
        5, lambda q, f: q.change("removed", f), 5),
    "ransom note alone": lambda p: p.change("added", FOLDER + r"\HOW_TO_DECRYPT.txt"),
    "starts at login (Run key)": lambda p: p.key(RUN),
    "starts at login (Startup folder shortcut)": lambda p: p.create(STARTUP + r"\update.lnk"),
    "scheduled task": lambda p: p.run("schtasks /create /tn x /tr notepad.exe /sc onlogon"),
    "deletes the backups": lambda p: p.run("vssadmin delete shadows /all /quiet"),
    "deletes the backups after an echo": lambda p: p.run("cmd /c echo hi & vssadmin delete shadows /all"),
    "switches Defender off": lambda p: p.key(r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware"),
    "drops a program in a folder named like PyInstaller's": lambda p: p.create(TEMP + r"\_MEI999\evil.exe").run(
        "evil.exe", TEMP + r"\_MEI999\evil.exe"),
    # Second round.
    "switches Defender off after an echo": lambda p: p.run(
        'powershell -c "echo hi; Set-MpPreference -DisableRealtimeMonitoring $true"'),
    "hides PowerShell behind the name notepad.exe": lambda p: p.run(
        "notepad Set-MpPreference -DisableRealtimeMonitoring $true", r"C:\Users\Public\notepad.exe"),
    "renames every file twice": lambda p: p.each(20, lambda q, f: q.change("renamed", f + ".1", f)
                                                 .change("renamed", f + ".2", f + ".1")),
    "renames every file, then deletes it": lambda p: p.each(20, lambda q, f: q.change("renamed", f + ".1", f)
                                                            .change("removed", f + ".1")),
    "renames every file and puts junk under the old name": lambda p: p.each(
        20, lambda q, f: q.change("renamed", f + ".enc", f).change("added", f)),
    "Run key and a scheduled task": lambda p: p.key(RUN).run("schtasks /create /tn x /tr a.exe /sc onlogon"),
    "drops a program and starts it at login": lambda p: p.create(TEMP + r"\u.exe").key(RUN),
    "looks for a VM, then stops": lambda p: p.run("cmd /c tasklist | findstr VBoxService"),
    "files changed by nobody we could name": lambda p: p.each(20, lambda q, f: q.change("renamed", f + ".x", f, pid=None)),
    "folder watcher lost events": lambda p: p.add("fs_change", action="overflow", path=FOLDER),
    "domain lookups got no answer": lambda p: p.add("dns_query", 100, SAMPLE, query="c2.example", status="1460"),
}
MUST_BE_MALICIOUS = {"renames every file", "encrypts to a copy, deletes the original",
                     "rewrites every file and leaves a readme", "renames 5 and deletes 5", "deletes the backups",
                     "deletes the backups after an echo", "switches Defender off",
                     "switches Defender off after an echo", "hides PowerShell behind the name notepad.exe",
                     "renames every file twice", "renames every file, then deletes it",
                     "Run key and a scheduled task", "drops a program and starts it at login"}


def numbered(p, path):
    """What a photo organizer does: a new name, the same extension."""
    folder, name = path.rsplit("\\", 1)
    p.change("renamed", f"{folder}\\2026-12-27 {name}", path)


def two_steps(p, path):
    """A batch renamer that goes through a temporary name, so that names can be swapped."""
    p.change("renamed", path + ".tmp", path).change("renamed", path.replace("doc", "holiday "), path + ".tmp")


# Harmless, but worth a look: suspicious at most, never malicious.
NOT_MALICIOUS = {
    "renames 10 files, extensions kept": lambda p: p.each(10, numbered),
    "renames every file, extensions kept": lambda p: p.each(20, numbered),
    "renames 10 files through a temporary name": lambda p: p.each(10, two_steps),
}


def verdict(case, **analysis):
    image, steps = case if isinstance(case, tuple) else (SAMPLE, case)
    program = Program(image)
    steps(program)
    engine = rules.Engine(sample_mode=True)
    for event in program.events:  # one by one, as in a live scan
        engine.feed([event])
    return report.final_verdict(engine, {"status": "ended", "end_reason": "finished", "fake_net": 1, **analysis}), engine


class QualityTest(unittest.TestCase):
    def test_harmless_programs_raise_no_alarm(self):
        for name, case in HARMLESS.items():
            with self.subTest(name):
                result, engine = verdict(case)
                self.assertEqual(result, "clean", dict(engine.matches))

    def test_renames_that_keep_the_extension_are_not_malicious(self):
        for name, case in NOT_MALICIOUS.items():
            with self.subTest(name):
                result, engine = verdict(case)
                self.assertEqual((result, set(engine.matches)), ("suspicious", {"mass_rename_same_ext"}))

    def test_extension_changes_must_reach_the_threshold_themselves(self):
        locked = lambda q, f: q.change("renamed", f + ".locked", f)
        self.assertEqual(verdict(lambda p: p.each(9, locked).each(9, numbered, 9))[0], "suspicious")
        result, engine = verdict(lambda p: p.each(10, locked).each(5, numbered, 10))
        self.assertEqual((result, set(engine.matches)), ("malicious", {"mass_rename"}))

    def test_renames_with_a_ransom_note_are_malicious(self):
        result, engine = verdict(lambda p: p.each(10, numbered).change("added", FOLDER + r"\HOW_TO_DECRYPT.txt"))
        self.assertEqual((result, set(engine.matches)), ("malicious", {"mass_rename_same_ext", "ransom_note"}))

    def test_threats_are_never_called_clean(self):
        for name, case in THREATS.items():
            with self.subTest(name):
                result, engine = verdict(case)
                self.assertNotEqual(result, "clean", dict(engine.matches))
                if name in MUST_BE_MALICIOUS:
                    self.assertEqual(result, "malicious", dict(engine.matches))


if __name__ == "__main__":
    unittest.main()
