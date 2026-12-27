"""Ranks what a program did, from 1 (soft threat) to 4 (critical threat).

The level comes only from the verdict and the findings that support it, so the same run always gets
the same level. It never changes the verdict. It says how bad the behaviour seen was, not how sure
Fennec is, and nothing about what the program did not do in this run.
"""

import rules

LEVELS = {1: "Soft threat", 2: "Moderate threat", 3: "High threat", 4: "Critical threat"}
# Damage that a restart does not undo, passwords in someone else's hands, or spreading further.
CRITICAL = {
    "mass_rename": "it made many files unusable, as ransomware does", "mass_delete": "it deleted many files",
    "disk_wipe": "it wiped a drive", "user_files": "it deleted the user's own files",
    "shadow_delete": "it removed the ways to recover", "credential_theft": "it went after passwords",
    "exfil": "it sent files away", "drive_spread": "it spread to other drives",
}

MANY_FILES = {"mass_modify", "mass_rename_same_ext"}  # suspicious, but more than a soft threat


def rate(verdict, rule_ids):
    """{"level": 0 to 4 or None, "label", "why", "rules"}. None: this run cannot be ranked."""
    found = [r for r in rules.RULES if r in set(rule_ids)]  # always in the same order
    high = [r for r in found if rules.RULES[r].severity == rules.HIGH]
    medium = [r for r in found if rules.RULES[r].severity == rules.MEDIUM]
    if verdict == "clean":
        return _level(0, "No threat", "no harmful behaviour was seen in this run", [])
    if verdict == "malicious":
        worst = [r for r in found if r in CRITICAL]
        if worst:
            return _level(4, LEVELS[4], "; ".join(CRITICAL[r] for r in worst), worst)
        if len(high) >= 2:
            return _level(4, LEVELS[4], f"it did {len(high)} different seriously harmful things", high)
        if high:
            return _level(3, LEVELS[3], "one seriously harmful action, without lasting damage to files or stolen passwords", high)
        return _level(3, LEVELS[3], rules.combination(medium) or "its findings together are malicious", medium)
    if verdict == "suspicious":
        many = [r for r in medium if r in MANY_FILES]
        if many:
            return _level(2, LEVELS[2], "it altered many files, although not clearly to destroy them", medium)
        if len(medium) >= 2:
            return _level(2, LEVELS[2], f"{len(medium)} suspicious actions, none of them clearly harmful", medium)
        return _level(1, LEVELS[1], "one suspicious action, which harmless programs can do too", medium)
    return _level(None, "Not ranked", "too little was seen to rank it; this does not mean that it is harmless", [])


def _level(level, label, why, rule_ids):
    return {"level": level, "label": label, "why": why, "rules": rule_ids}


def sentence(threat):
    """For the reports: 'Critical threat (4 of 4): it deleted many files.'"""
    place = f" ({threat['level']} of 4)" if threat["level"] else ""
    return f"{threat['label']}{place}: {threat['why']}."
