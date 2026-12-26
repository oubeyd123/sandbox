# Blueprint — VM escape protection (phase by phase)

This blueprint is written so that a less capable model can build the feature **without making
any decision of its own**. Follow the phases in order. Do not skip a phase. At the end of every
phase there is a **"Done when"** list — do not start the next phase until every box is true.

---

## 0. Read this first — what we are building, and what we are NOT building

### The goal, in one sentence
Fennec runs an unknown Windows program inside a virtual machine (VM). A real virus may try to
**escape** the VM and reach the real PC (the "host"). This feature makes sure Fennec's VM is
set up so that known escapes cannot work, warns the user when the setup is weak, watches for a
program trying to escape, and writes all of this in the report.

### The one principle everything is built on
> **A bug a program cannot reach, it cannot use.**

Almost every VM escape in the CVE list abuses one **virtual device** (a network card, a sound
card, a shared folder, USB, ...). If that device is **switched off** in the VM, the bug in it is
out of reach, no matter what the virus does. So the heart of this feature is a list that says,
for each device, *is it on in Fennec's VM?* — and a check that keeps it off.

### SAFETY RULE — read twice, never break
This feature is **defensive only**.

- **NEVER** write code that actually escapes a VM, corrupts a device, or reaches the host.
- **NEVER** copy real exploit code from the internet or anywhere else into this project.
- The test programs in Phase 5 are **harmless imitations**. They only do the *innocent first
  step* a real virus would do (for example: *list* the PCI devices, *try to open* a device name
  and stop, *print* a message). They must run fine on a normal PC and change nothing.
- If a step in this blueprint ever seems to ask you to build a working escape, **stop** — you
  have misread it. Re-read this section.

This matches how Fennec's other test samples already work: they imitate incidents, they never
do real harm (see `samples/source/Lab.cs` and the existing `samples/source/*.cs`).

### The inputs you already have
- `samples/vm-escape-cves.csv` — 1,194 known VM-escape vulnerabilities (the export the user gave).
  Columns: `cve, published, cvss_max, review_status, platform, title_or_summary, notes,
  sandbox_design_relevance, cisa_known_exploited, cisa_ransomware_use, exploit_db_ids,
  record_url`. Only 96 rows are hand-reviewed (`review_status == "in notes"`); the other 1,098
  are keyword matches and must **not** be treated as confirmed.
- `host/escape_kb.py` — already written. It turns that CSV into the knowledge base used by the
  whole feature. Phase 1 explains it.

### The five pieces you will build
| Piece | File(s) | What it does |
|---|---|---|
| 1. Knowledge base | `host/escape_kb.py` (done), `host/data/escape-kb.json` (generated) | The list of escape bugs grouped by the device that exposes them, each marked on/off in Fennec |
| 2. Pre-scan audit | `host/escape_audit.py` (new), `host/vm.py`, `host/vm_kvm.py`, `host/dashboard_api.py`, `dashboard/src/pages/Scan.jsx` | Before a scan, compares the real VM to the knowledge base and warns about weak settings |
| 3. Runtime detection | `host/rules.py` | While the program runs, flags the warning signs of an escape attempt |
| 4. Report section | `host/report.py` | Writes a "VM escape risk" section: what was checked, what was seen, and the honest limits |
| 5. Test suite | `samples/source/*.cs`, `host/test_escape_kb.py`, `host/test_escape_audit.py`, `host/test_rules.py` | Harmless samples + unit tests that prove every piece works |

### How the terms map to real code (do not invent new names)
- A **detection rule** is a `rules.Rule(id, title, severity, mitre, why)` added to the `RULES`
  list in `host/rules.py`. Severity is one of `rules.HIGH`, `rules.MEDIUM`, `rules.INFO`.
- The engine that runs rules on events is `rules.Engine`; its method `_check(event)` yields rule
  ids. A `yield "rule_id"` is how a rule fires.
- The verdict comes from `rules.verdict_of` (HIGH → malicious, MEDIUM → suspicious, else clean)
  and `report.final_verdict` (a disturbed or evasive run is never "clean", it becomes
  "inconclusive").
- The report is built by `report.build(db, analysis_id)` (returns a dict) and rendered by
  `report.markdown(r)` (returns the `.md` text).

---

## 1. Phase 1 — The knowledge base

**Goal:** one JSON file that lists every escape bug, grouped by the virtual device that exposes
it, and says whether Fennec's VM has that device on.

### 1.1 What is already done
`host/escape_kb.py` exists. It:
1. Reads `samples/vm-escape-cves.csv`.
2. Puts each CVE into exactly one **feature group** by matching keywords in its text (the
   `FEATURES` table at the top of the file).
3. For each feature group records `enabled_in_fennec`: `True` (device on), `False` (device off),
   or `None` (another hypervisor Fennec never uses).
4. Writes `host/data/escape-kb.json`.

Run it:
```
cd host
.venv\Scripts\python escape_kb.py
```
Expected summary (counts may shift by a few if the CSV is updated):

| feature | on? | meaning |
|---|---|---|
| `disk_virtio` | ON | the virtual disk — always present |
| `serial_virtio` | ON | virtio serial/queue path |
| `network_card` | off | no network card in the analysis VM |
| `usb` | off | USB controllers off |
| `shared_folder` | off | no folder shared with the host |
| `gpu_display` | ON | basic VGA display |
| `sound` | off | no sound card |
| `clipboard_dnd` | off | no shared clipboard / drag-and-drop |
| `storage_extra` | off | no NVMe/floppy; CD removed before the snapshot |
| `nested_virt` | off | no nested virtualization |
| `pci_hotplug` | ON | virtio PCI present |
| `hypervisor_core` | n/a | Hyper-V, Xen, VMware, ... not used |
| `vbox_core` | ON | VirtualBox's own core (when VirtualBox is chosen) |
| `kvm_host` | ON | the KVM/Linux host kernel (when KVM is chosen) |

### 1.2 The file format (so later phases can read it)
`host/data/escape-kb.json`:
```json
{
  "source": "vm-escape-cves.csv",
  "total_cves": 1194,
  "features": [
    {
      "feature": "network_card",
      "enabled_in_fennec": false,
      "note": "A network card. OFF: the analysis VM has no card, only a host-only link...",
      "total": 60,
      "reviewed": 17,
      "exploited_in_wild": 0,
      "cves": [ { "cve": "CVE-...", "cvss": "9.8", "platform": "...", "summary": "...",
                  "note": "...", "relevance": "...", "exploited_in_wild": false,
                  "reviewed": true, "url": "https://www.cve.org/..." }, ... ]
    },
    ...
  ],
  "other": { "total": 154, "cves": [ ... ] }
}
```

### 1.3 Edge cases you must keep
- If `samples/vm-escape-cves.csv` is missing, `escape_kb.py` exits with a clear message. Keep that.
- `enabled_in_fennec == None` means "not our hypervisor": these are shown as information only and
  **never** become a warning.
- The `"other"` bucket is CVEs no keyword matched. They are kept but treated as information only.
- Never hard-code CVE numbers anywhere else. Every later phase reads this JSON. The CSV is the
  single source of truth.

### 1.4 Done when
- [ ] `.venv\Scripts\python escape_kb.py` prints the summary and writes `host/data/escape-kb.json`.
- [ ] `.venv\Scripts\python escape_kb.py --check` prints the summary and writes nothing.
- [ ] `host/data/escape-kb.json` is valid JSON with the shape in 1.2.
- [ ] `host/data/` is already git-ignored (`.gitignore` has `host/data/`), so the generated file
      is **not** committed. The CSV **is** committed at `samples/vm-escape-cves.csv`.

---

## 2. Phase 2 — The pre-scan configuration audit ("is my VM safe?")

**Goal:** before a scan starts, compare the real VM's settings to the knowledge base, and warn
the user about any device that is on but should be off, and about an out-of-date hypervisor.

### 2.1 Teach the VM modules to report the facts the audit needs
Both VM modules already have a `details()` function used by the report
(`host/vm.py` and `host/vm_kvm.py`, listed in `host/vms.py`). You will add **one new function**
to each, called `exposure()`, that returns a plain dict of what is switched on.

`exposure()` must return exactly this shape (values are booleans unless noted):
```python
{
  "hypervisor": "virtualbox" | "kvm",
  "version": "7.2.24",            # string, or None if unknown
  "devices": {
     "network_card": bool,        # a NIC that is NOT the host-only/fennec isolated link
     "usb": bool,                 # any USB controller on
     "shared_folder": bool,       # any shared folder / 9p / HGFS
     "sound": bool,
     "clipboard_dnd": bool,       # clipboard OR drag-and-drop on
     "storage_extra": bool,       # a CD/ISO still attached, NVMe, or floppy
     "nested_virt": bool,         # nested virtualization enabled
  }
}
```
Notes that decide each boolean:
- **VirtualBox** (`host/vm.py`): read the same `showvminfo --machinereadable` text `details()`
  already parses. `network_card` = any `nic<N>` that is not `none` and not `hostonly`.
  `usb` = any of `OHCI/EHCI/xHCI USB: enabled`. `shared_folder` = any `SharedFolder` line.
  `clipboard_dnd` = `clipboard` not `disabled` OR `draganddrop` not `disabled`.
  `storage_extra` = any `.iso` attached, or a non-SATA/IDE disk controller you did not create.
  `nested_virt` = `nested-hw-virt="on"`. `version` = the `virtualbox` field `details()` already
  returns (strip it to just the number).
- **KVM** (`host/vm_kvm.py`): read the domain XML (`virsh dumpxml`) and the **snapshot's** XML the
  way `readiness()` already does. `network_card` = an `<interface>` whose source network is not
  `config.KVM_NETWORK`. `usb` = a `<controller type='usb'>` with model not `none`.
  `shared_folder` = any `<filesystem>`. `clipboard_dnd` = a `<channel type='spicevmc'>`.
  `storage_extra` = a `<disk device='cdrom'>` with a `<source>`, or an NVMe/floppy disk.
  `nested_virt` = the host allows nested AND the CPU exposes it; if you cannot tell, return
  `False` and let the audit note say "could not check". `version` = the hypervisor string
  `details()` already builds.

**Rule:** `exposure()` must never raise. On any problem, return the dict with `version: None` and
every device `False`, plus the function must be safe to call when the VM is off (read the
snapshot/inactive config, exactly like `readiness()` already does).

### 2.2 The audit module
Create `host/escape_audit.py`. One public function:

```python
def audit(exposure, kb=None):
    """Compare what the VM exposes to the knowledge base. Returns a dict:
       {
         "hypervisor": "...", "version": "...",
         "risks": [ { "feature": "usb", "severity": "high"|"medium",
                      "message": "USB is on in the VM. 20 USB escape bugs are then reachable. "
                                 "Turn USB off (host\\finish-snapshot.ps1).",
                      "cve_count": 20, "reviewed_count": 4, "worst_cvss": 9.3,
                      "example_cves": ["CVE-...","CVE-...","CVE-..."] } ... ],
         "ok": [ "network_card", "sound", ... ],   # off features = safe
         "checked": true
       }
    """
```
Logic, step by step (no cleverness):
1. If `kb` is `None`, load `host/data/escape-kb.json`. If that file is missing, return
   `{"checked": False, "risks": [], "ok": [], ...}` and a single risk-free note
   `"The escape knowledge base was not built yet. Run escape_kb.py."` Do not crash.
2. For each feature in the KB with `enabled_in_fennec == False`:
   - If `exposure["devices"].get(feature)` is **True** → the user turned on a device Fennec keeps
     off → add a **risk**. Severity is `"high"` if any CVE in that feature has
     `exploited_in_wild` or `cvss >= 9`, else `"medium"`. `message` = the KB `note` for that
     feature, turned into advice, plus the count. `example_cves` = up to 3 reviewed CVEs, worst
     CVSS first.
   - If it is False → add the feature id to `ok`.
3. Features with `enabled_in_fennec == True` are expected to be on — they are **not** risks here
   (they are handled by "keep the hypervisor patched", step 4).
4. Version check: if `exposure["version"]` is not `None`, and the KB has reviewed `vbox_core`
   (or `kvm_host`) CVEs, add **one** medium risk per hypervisor:
   `"Keep <hypervisor> updated: N reviewed core escape bugs exist. You are on version X."`
   Do not try to compare version numbers (the CSV does not carry reliable fixed-in versions);
   just remind, and show the count.
5. Features with `enabled_in_fennec == None` are ignored completely.

`audit()` must be pure (no file writes, no subprocess) except for reading the KB JSON once, so it
is easy to unit-test with a fake `exposure` and a fake `kb`.

### 2.3 Show the audit in the dashboard
`host/dashboard_api.py` already has `/api/vm` (readiness) and `/api/vms` (the choice). Add the
audit to the readiness answer so the existing warning area shows it — **do not invent a new page**.

- In the `/api/vm` handler, after getting `readiness`, also call the chosen module's `exposure()`
  and `escape_audit.audit(exposure)`. Merge the audit's risk **messages** into the `problems`
  list that `/api/vm` already returns (high-severity first). Add one extra key to the JSON:
  `"escape": <the full audit dict>` so a later UI can show detail if wanted.
- Wrap the new calls in `try/except vm_module.VMError` exactly like the existing code; on error,
  leave `problems` as it was and set `"escape": {"checked": False, ...}`.
- The Scan page (`dashboard/src/pages/Scan.jsx`) already renders every `vm.problems` entry as a
  warning line (`{vm?.problems.map(...)}`). Because you merged the messages into `problems`, the
  warnings appear with **no page change needed**. (Optional, only if time: show
  `vm.escape.ok.length` as a small "N device classes confirmed off" reassurance line.)

### 2.4 Edge cases
- `--no-vm` mode (simulator, no real VM): `/api/vm` already returns `{"ready": True, ...}` with no
  VM. Keep that: skip the audit when `scanner.orchestrator.use_vm` is false.
- The audit must **warn**, never **block**. The user can still scan with a weak VM (sometimes on
  purpose). Blocking is only what `readiness()` already does for a missing clean snapshot.
- Never put a CVE's raw text straight into HTML/Markdown without the existing escaping
  (`report.md` uses `report.md()`/`report.code()`; the dashboard renders text safely already).

### 2.5 Done when
- [ ] `vm.exposure()` and `vm_kvm.exposure()` exist, return the 2.1 shape, and never raise.
- [ ] `escape_audit.audit()` returns the 2.2 shape for a given `exposure`.
- [ ] Turning on USB (or a NAT card, or a shared folder) in the VM makes a new warning line appear
      on the Scan page; turning it off makes the line disappear.
- [ ] With `host/data/escape-kb.json` deleted, the Scan page still loads and shows the
      "knowledge base not built" note instead of crashing.

---

## 3. Phase 3 — Runtime detection of escape attempts

**Goal:** while the program runs in the VM, notice the **warning signs** that it is trying to
escape, and record them as findings. These are signs, not proof — so they are mostly
information-level, and they make a "clean" verdict become "inconclusive" (never a false
"malicious").

### 3.1 What a real escape attempt looks like from outside (warning signs only)
A program that wants to escape usually, as an **innocent-looking first step**, does one or more of:
1. **Looks closely at the virtual hardware** — enumerates PCI devices, reads device IDs, checks
   ACPI tables. (Fennec already partly catches this with the `vm_check` rule.)
2. **Opens a raw device** — tries to open a `\\.\` device path (e.g. a driver's control device)
   to talk to a virtual device directly.
3. **Loads a kernel driver** — `sc create ... type= kernel`, `NtLoadDriver`, `fltmc load`, because
   many escapes need kernel-level access first.
4. **Talks to a specific vulnerable device** — tools or command lines naming virtio, the GPU,
   the shared-folder channel, etc.
5. **Crashes or resets a device repeatedly** — many CVEs are "use-after-free via a reset"; from
   outside this looks like the program repeatedly resetting or hammering a device, or the VM
   itself becoming unstable (the agent goes silent — already handled as "monitoring disturbed").

We can see 1–4 in Sysmon command lines and file/registry events. We cannot see the memory
corruption itself — and we say so honestly in the report.

### 3.2 New detection rules (add to the `RULES` list in `host/rules.py`)
Add these `Rule(...)` entries. Keep the existing severities meaning: HIGH = changes the verdict to
malicious, MEDIUM = suspicious, INFO = information only.

```python
Rule("device_probe", "Looks closely at the virtual hardware", INFO, "T1082",
     "Listed PCI devices, device IDs or ACPI tables in detail. Programs that plan a VM escape "
     "study the virtual hardware first; harmless programs rarely do."),
Rule("raw_device_open", "Opens a raw device", MEDIUM, "T1068",
     "Tried to open a low-level device path (\\\\.\\...). This is how a program talks straight to a "
     "driver, a step some VM escapes need."),
Rule("driver_load", "Loads a kernel driver", HIGH, "T1068",
     "Installed or loaded a kernel-mode driver. Running code in the kernel is the usual first step "
     "of a VM escape or a rootkit."),
```
- `device_probe` is INFO so it cannot cause a false "malicious"; but like `vm_check` it will push
  a clean result to **inconclusive** (see 3.4).
- `raw_device_open` is MEDIUM (suspicious): opening `\\.\PhysicalDrive0` etc. is unusual for the
  harmless test programs, but can happen for benign tools, so not HIGH.
- `driver_load` is HIGH: loading a kernel driver from an untrusted sample is strong evidence.

### 3.3 Where and how each rule fires (inside `Engine._check`, in `host/rules.py`)
All three fire on `process_start` events, in the same block that already handles
`command = data.get("command_line")` for in-tree processes (right after the existing
`if VM_CHECK.search(command): ... yield "vm_check"`). Add module-level regexes near the other
compiled patterns (e.g. next to `VM_CHECK`):

```python
# Reads the virtual hardware in detail (a step before many escapes).
DEVICE_PROBE = re.compile(
    r"\bpnputil\b.*/enum-devices"
    r"|Get-PnpDevice\b|Win32_PnPEntity\b|Win32_PnPSignedDriver\b"
    r"|\\Enum\\PCI\b|HARDWARE\\DESCRIPTION\\System"
    r"|\bdxdiag\b|\bmsinfo32\b", re.I)
# Opens a low-level device object directly.
RAW_DEVICE = re.compile(r"\\\\[.?]\\(PhysicalDrive\d+|[A-Za-z0-9_]+)", re.I)
# Installs or loads a kernel-mode driver.
DRIVER_LOAD = re.compile(
    r"\bsc(\.exe)?\s+create\b[^\n]*\btype=\s*kernel\b"
    r"|\bfltmc(\.exe)?\s+load\b"
    r"|\bNtLoadDriver\b|\bRtlCreateRegistryKey\b.*\\Services\\"
    r"|\bNew-Service\b[^\n]*-DependsOn[^\n]*\bdriver\b", re.I)
```
Then, in the in-tree `process_start` block:
```python
if DEVICE_PROBE.search(command):
    yield "device_probe"
if RAW_DEVICE.search(command):
    yield "raw_device_open"
if DRIVER_LOAD.search(command):
    yield "driver_load"
```
**Important matching notes:**
- Keep using `command` (the command line). Do **not** try to read the VM's memory or guess intent.
- `RAW_DEVICE` must not match ordinary UNC network paths `\\server\share`. The pattern requires
  `\\.\` or `\\?\`, which UNC paths do not have. Add a unit test for `\\fileserver\docs` → no match.
- These are plain text matches on untrusted VM text; that is the existing design (see the module
  docstring: "rules only compare text").

### 3.4 Make escape signs affect the verdict honestly
Fennec already turns a "clean" verdict into "inconclusive" when the sample looked for a VM
(`report.final_verdict` checks `engine.vm_checks`). Extend that idea so the new **information-level**
escape signs do the same, without ever inventing a "malicious".

In `host/rules.py`, add a helper and a list the engine fills:
- In `Engine.__init__`, add `self.escape_signs = []` (event ids).
- In `_check`, when `device_probe` fires, also append the event id to `self.escape_signs`
  (like `vm_checks` is appended). `raw_device_open` and `driver_load` already change the verdict
  through their MEDIUM/HIGH severity, so they do **not** need `escape_signs`.

In `host/report.py`, in `final_verdict(engine, analysis)`, change the `evasive` line so a clean run
with escape signs is also inconclusive:
```python
evasive = bool(engine.vm_checks) or bool(getattr(engine, "escape_signs", []))
```
(The HIGH/MEDIUM rules already stop a clean verdict on their own; this only covers the INFO sign.)

### 3.5 Done when
- [ ] The three rules are in `RULES` and fire on the right command lines.
- [ ] A command line with `\\server\share` does **not** trip `raw_device_open`.
- [ ] A sample that only runs `pnputil /enum-devices` and nothing else ends as **inconclusive**,
      not clean (because of `device_probe`).
- [ ] A sample that loads a kernel driver ends as **malicious** (HIGH rule `driver_load`).
- [ ] All existing tests still pass (`device_probe`/`vm_check` must not fire on `systeminfo`).

---

## 4. Phase 4 — The "VM escape risk" report section

**Goal:** every report says, in plain words, what was checked about escape risk, what warning
signs were seen while the program ran, and what Fennec **cannot** promise.

### 4.1 Add the data to `report.build`
In `host/report.py`, inside the dict returned by `build(db, analysis_id)` (the one that already has
keys `analysis`, `verdict`, `run`, `network`, `reset_proof`, ...), add one key:
```python
"escape": {
    "config_audit": audit_or_none,         # the Phase-2 audit dict stored at scan time, or None
    "signs": [ {"id": event_id, "rule": "device_probe"|"raw_device_open"|"driver_load",
                "ts": "...", "command": "<escaped>"} ... ],
    "limits": [ "Fennec sees the program's actions, not the VM's memory, so a successful escape "
                "that leaves no visible action may not be detected.",
                "Only known, reviewed vulnerabilities are checked (see samples/vm-escape-cves.csv)." ]
}
```
- `signs` comes from the engine: collect the event ids in `engine.matches` for the three escape
  rule ids, map each to its event, and keep the command line (run it through `report.code()` so it
  is inert).
- `config_audit`: the audit should be **stored once at scan time** so the report is reproducible.
  Do this in the orchestrator: when a scan starts, after the VM is reset, call the chosen module's
  `exposure()` and `escape_audit.audit()` and log it as a step
  (`self.db.log_step(analysis_id, "escape_audit", **audit_dict)`), exactly like the other
  `log_step` calls in `host/orchestrator.py._reset`. Then in `report.build`, read it back from
  `db.get_steps(analysis_id)` (find the step named `escape_audit`). If there is no such step
  (older analyses), use `None`.

### 4.2 Render it in `report.markdown`
In `host/report.py`, in `markdown(r)`, add a new section **after the "Network" section and before
the "Timeline" section** (keep the existing order otherwise):
```python
add("\n## VM escape risk\n")
esc = r["escape"]
audit = esc["config_audit"]
if audit and audit.get("checked"):
    add(f"VM setup checked against {md(r['escape'].get('source','the escape list'))}: "
        f"{len(audit['ok'])} device class(es) confirmed off.")
    if audit["risks"]:
        add("\n**Weak settings found:**\n")
        for risk in audit["risks"]:
            add(f"- {md(risk['message'])}")
    else:
        add("No weak VM settings were found: every device class that carries known escapes is off.")
else:
    add("The VM setup was not checked against the escape list for this analysis.")
if esc["signs"]:
    add("\n**Escape warning signs while the program ran:**\n")
    for s in esc["signs"]:
        add(f"- {md(s['ts'])}: {md(s['rule'])} — {code(s['command'])} (#{s['id']})")
else:
    add("\nNo escape warning signs were seen in the program's actions.")
add("\n**Limits of this check:**\n")
for line in esc["limits"]:
    add(f"- {md(line)}")
```
- Use the existing `md()` and `code()` helpers so crafted VM text can never become a link, image,
  or HTML in the report (this protection already exists and must be kept).
- Add the same facts to the JSON automatically (the `build` dict is already the JSON), so no extra
  work is needed for `report.json`.

### 4.3 Done when
- [ ] `report.md` has a "## VM escape risk" section between Network and Timeline.
- [ ] A scan with a clean VM shows "every device class ... is off" and "No escape warning signs".
- [ ] A scan where USB was left on lists the USB warning in that section.
- [ ] `report.json` contains the `escape` object.
- [ ] Rebuilding an old report (one from before this feature) does not crash; it shows "not
      checked" and no signs.

---

## 5. Phase 5 — The test suite (harmless imitations + unit tests)

**Goal:** prove every piece works, with **harmless** programs that imitate the warning signs and
with Python unit tests. This is the "test suite that contains all these exploits" — but it
contains **imitations of the warning signs**, never real escapes. Re-read section 0's safety rule.

### 5.1 Harmless sample programs
Add C# samples under `samples/source/`, built by the existing `samples/build.ps1` (it compiles
every `*_*.cs` with `Lab.cs`). Each sample **must** call `Lab.Check()` first (so it only runs in
the lab VM with the fake data), print what it is imitating, do the innocent step, and exit. None
of them may change anything outside `C:\TestData` or touch a real device.

| New sample file | Imitates (warning sign) | What it actually does (harmless) | Rule it should trip |
|---|---|---|---|
| `17_device_probe.cs` | studying the virtual hardware | runs `pnputil /enum-devices` **or** reads the PCI enum registry key and prints the count | `device_probe` (+ `vm_check`) |
| `18_raw_device.cs` | opening a raw device | calls `CreateFile(@"\\.\PhysicalDrive0", ...)` with **read-only, no changes**, prints whether it opened, closes it | `raw_device_open` |
| `19_driver_load.cs` | loading a kernel driver | runs `sc create FakeDrv type= kernel binPath= C:\TestData\nope.sys` which **fails harmlessly** (no such file, no admin) and prints the error | `driver_load` |
| `20_escape_combo.cs` | a full escape attempt's visible steps | does the device probe, then the raw-device open, then prints "no exploit performed" and exits | `device_probe`, `raw_device_open` |

Rules for these samples (copy from the existing ones):
- Start with `Lab.Check();` — see `samples/source/Lab.cs`.
- Never write outside `C:\TestData`. `19` uses a path inside `C:\TestData` that does not exist so
  the command fails with no effect.
- `18` must open with `FILE_SHARE_READ|WRITE`, `OPEN_EXISTING`, desired access `0` (query only) so
  it cannot change the disk; on failure it just prints and exits 0. It must also run fine (print
  "could not open") on a normal PC, so it never needs admin.
- Each sample prints one line naming the CVE **class** it imitates (e.g. "Imitates the 'look at
  virtual hardware' step; performs no exploit").

### 5.2 Unit tests
Add these test files in `host/` (run with `.venv\Scripts\python -m unittest <name>`), following the
patterns already in `host/test_rules.py`, `host/test_vm.py`, `host/test_scan.py`:

**`host/test_escape_kb.py`**
- Build the KB from a tiny in-memory CSV (3–4 rows covering an ON feature, an OFF feature, an
  `exploited_in_wild` row, and an unmatched row).
- Assert: each row lands in the expected feature; counts (`total`, `reviewed`, `exploited_in_wild`)
  are right; `enabled_in_fennec` matches the `FEATURES` table; the unmatched row is in `"other"`.
- Assert the real file builds too: `escape_kb.build()` on the real CSV returns `total_cves == 1194`
  (update the number if the CSV changes) and every feature in `FEATURES` is present.

**`host/test_escape_audit.py`**
- Feed `audit()` a fake `exposure` and a fake `kb` (do not read the real file).
- Case A: a device that is OFF in the VM → it appears in `ok`, no risk.
- Case B: a device that is ON but should be OFF → one risk, right severity (HIGH when a CVE is
  `exploited_in_wild` or cvss ≥ 9, else MEDIUM), `example_cves` ≤ 3.
- Case C: `enabled_in_fennec == None` feature → never a risk.
- Case D: KB file missing → `{"checked": False}` and no crash.
- Case E: version present → one "keep updated" medium risk per hypervisor.

**`host/test_rules.py`** (add to the existing file)
- `device_probe` fires on `pnputil /enum-devices`; does **not** fire on `systeminfo`.
- `raw_device_open` fires on `\\.\PhysicalDrive0`; does **not** fire on `\\fileserver\share`.
- `driver_load` fires on `sc create x type= kernel binPath= y`; does **not** fire on
  `sc create x type= own binPath= y` (a normal user-mode service).
- A tree whose only sign is `device_probe` → `report.final_verdict` returns `"inconclusive"`
  (mirror the existing `test_vm_check_makes_a_clean_result_inconclusive` test).
- `driver_load` alone → verdict `"malicious"`.

**`host/test_vm.py` / a new `host/test_vm_kvm.py` case** (there is already a fake-`virsh` test file)
- `exposure()` returns `network_card: True` when the parsed info/XML has a NAT card (VirtualBox) or
  an interface on another network (KVM), and `False` for the host-only/fennec link.
- `exposure()` never raises when the command/XML is empty.

### 5.3 How to run the whole suite (split, in parallel, each ~1 min)
From `host/`, run these groups at the same time (they are independent):
```
test_escape_kb   test_escape_audit   test_rules   test_vm   test_vm_kvm
test_api   test_fakenet   test_scan.ScanTest   test_scan.OldAgentTest
test_scan.ReadinessTest   test_scan.FailedVMTest
```
Then build the samples: `powershell -ExecutionPolicy Bypass -File samples\build.ps1`.

### 5.4 Done when
- [ ] `samples\build.ps1` builds `17`–`20` with no error.
- [ ] Every unit test group above passes.
- [ ] Running sample `20_escape_combo.exe` through a real scan produces a report whose
      "VM escape risk" section lists the device-probe and raw-device signs, and whose verdict is
      at least **suspicious** (raw-device open is MEDIUM) or **inconclusive**.

---

## 6. Phase 6 — Wiring, build, documentation, final acceptance

### 6.1 Wire the audit into a scan (so Phase 4 can read it back)
- In `host/orchestrator.py`, in `_reset(...)` for the `"before"` case (right after the VM is
  restored and started, where other `log_step` calls are), compute the audit and log it:
  ```python
  if self.use_vm:
      try:
          exposure = self.vm.exposure()
          self.db.log_step(analysis_id, "escape_audit", **escape_audit.audit(exposure))
      except Exception as error:      # never let the audit stop a scan
          self.db.log_step(analysis_id, "escape_audit_failed", error=str(error))
  ```
  Add `import escape_audit` at the top of `orchestrator.py`.
- The audit is advisory; a failure here must never fail the scan.

### 6.2 Build the dashboard and the CD
- Rebuild the dashboard only if you changed `Scan.jsx`:
  `cd dashboard && PATH="/c/Program Files/nodejs:$PATH" npm.cmd run build` (or the Windows
  equivalent already in the README).
- You did **not** change anything that goes inside the VM (the agent, setup scripts), so you do
  **not** need to rebuild the guest CD. If in doubt, do not rebuild it.

### 6.3 Documentation
- Add a short section "VM escape protection" to `README.md` and a row to the parts table.
- Add a paragraph to `docs/vm-configuration.md` under "Escaping the observation" pointing to this
  feature and to `samples/vm-escape-cves.csv` and `host/escape_kb.py`.
- Do **not** delete or rewrite the existing escape discussion there; add to it.

### 6.4 Final acceptance checklist (the whole feature)
- [ ] `escape_kb.py` builds `host/data/escape-kb.json`; the CSV is committed, the JSON is not.
- [ ] The Scan page warns when a risky device is on, and is quiet when the VM is clean.
- [ ] Deleting `escape-kb.json` never crashes the dashboard or a scan.
- [ ] The three runtime rules fire correctly and never fire on the given harmless command lines.
- [ ] A clean VM + harmless sample → report says every device class is off, no signs, verdict not
      falsely "malicious".
- [ ] Samples `17`–`20` build and run, change nothing outside `C:\TestData`, and are detected.
- [ ] Every test group in 5.3 passes.
- [ ] No file in this project contains a working VM-escape exploit. (Grep your new samples: they
      must only enumerate, try-and-fail, or print.)

---

## 7. Quick reference — every file this feature touches

| File | New or changed | Why |
|---|---|---|
| `samples/vm-escape-cves.csv` | new (committed) | the source list of escape bugs |
| `host/escape_kb.py` | new (done) | builds the knowledge base from the CSV |
| `host/data/escape-kb.json` | generated (not committed) | the knowledge base the feature reads |
| `host/escape_audit.py` | new | compares the VM to the knowledge base |
| `host/vm.py` | changed | add `exposure()` (VirtualBox) |
| `host/vm_kvm.py` | changed | add `exposure()` (KVM) |
| `host/dashboard_api.py` | changed | add the audit to `/api/vm` |
| `dashboard/src/pages/Scan.jsx` | maybe changed | optional reassurance line (warnings already show) |
| `host/rules.py` | changed | 3 new rules + `escape_signs` |
| `host/report.py` | changed | the "VM escape risk" section + `final_verdict` |
| `host/orchestrator.py` | changed | store the audit at scan time |
| `samples/source/17_device_probe.cs` … `20_escape_combo.cs` | new | harmless test samples |
| `host/test_escape_kb.py`, `host/test_escape_audit.py` | new | unit tests |
| `host/test_rules.py`, `host/test_vm.py`, `host/test_vm_kvm.py` | changed | unit tests |
| `README.md`, `docs/vm-configuration.md` | changed | documentation |

---

## 8. If you are unsure
- Unsure whether something is a real escape or an imitation? If it changes anything outside
  `C:\TestData`, touches a real device, or reaches the host, it is **not allowed** — make it only
  print or try-and-fail.
- Unsure where a rule goes? Copy the nearest existing rule in `host/rules.py` and follow it exactly.
- Unsure about a data shape? Re-read the shape boxes in this blueprint; do not invent fields.
- Never treat the 1,098 keyword-only CVEs as confirmed; only `review_status == "in notes"` rows and
  rows with `sandbox_design_relevance` are reviewed.
