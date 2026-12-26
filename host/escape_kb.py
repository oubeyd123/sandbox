"""Turns the CVE export (samples/vm-escape-cves.csv) into data/escape-kb.json.

    .venv\\Scripts\\python escape_kb.py            # writes the file, prints a summary
    .venv\\Scripts\\python escape_kb.py --check    # only prints the summary

Every CVE gets one feature (the virtual device it needs) and one hypervisor it applies to.
Both are keyword guesses from the row's text: good for priorities, not proof that a VM is
vulnerable or safe. Only rows marked reviewed were read by a person.
"""

import argparse
import csv
import json
import re
from pathlib import Path

import config

CSV = Path(__file__).resolve().parent.parent / "samples" / "vm-escape-cves.csv"
OUT = config.DATA / "escape-kb.json"

# (feature, words that name it, expected on with VirtualBox, expected on with KVM). First match wins.
FEATURES = [
    ("network_card", r"e1000|rtl8139|pcnet|vmxnet3|virtio-net|vhost|slirp|checksum|dhcp", True, True),
    ("disk_virtio", r"virtio-blk|virtio.?scsi", False, False),  # both VMs use a SATA disk
    ("serial_virtio", r"virtio-serial|dma reentrancy", False, False),
    ("usb", r"\busb\b|xhci|ehci|ohci|vbluetooth", False, False),
    ("shared_folder", r"9pfs|virtiofs|hgfs|shared folders?|directory traversal", False, False),
    ("gpu_display", r"virtio-gpu|svga|\bvga\b|cirrus|opengl|remotefx|vgpu|video|display", True, True),
    ("sound", r"virtio-snd|\bsound\b|\baudio\b|\bhda\b", False, False),
    ("clipboard_dnd", r"drag-and-drop|drag and drop|\bdnd\b|clipboard", False, False),
    ("storage_extra", r"\bnvme\b|floppy|\bfdc\b", False, False),
    ("nested_virt", r"nested|shadow paging|\bsvm\b|\bvmx\b", False, False),
    ("pci_hotplug", r"hot-?unplug|hot-?plug|virtio-pci|root port", False, True),
    ("vbox_core", r"virtualbox|vbox", True, False),
    ("kvm_host", r"\bkvm\b|qemu", False, True),
]
# Which hypervisor a CVE is about: the platform column decides, the title only if it says nothing.
HYPERVISORS = [
    ("virtualbox", r"virtualbox|vbox"),
    ("other", r"vmware|esxi?\b|workstation|fusion|hyper-?v|windows|\bxen|xapi|powervm|bhyve|freebsd|parallels|^desktop$"
              r"|qnx|hyperkit|firecracker|cloud.?hypervisor|kata|dragonball|microvm|illumos"),
    ("kvm", r"qemu|\bkvm\b|slirp|linux|kernel"),
]


def hypervisor_of(row):
    for text in (row["platform"], row["title_or_summary"]):
        for name, words in HYPERVISORS:
            if re.search(words, text, re.I):
                return name
    return "other"


def feature_of(row):
    text = " ".join((row["title_or_summary"], row["notes"], row["platform"]))
    return next((f[0] for f in FEATURES if re.search(f[1], text, re.I)), "unknown")


def build(path=CSV):
    with open(path, encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    found = {}
    for row in rows:
        found.setdefault((feature_of(row), hypervisor_of(row)), []).append({
            "cve": row["cve"], "cvss": float(row["cvss_max"]) if row["cvss_max"] else None,
            "summary": row["title_or_summary"], "reviewed": row["review_status"] == "in notes",
            "exploited": row["cisa_known_exploited"] == "yes", "url": row["record_url"]})
    features = []
    for name, _words, vbox_on, kvm_on in [*FEATURES, ("unknown", "", None, None)]:
        cves = {h: sorted(found.get((name, h), []), key=lambda c: (not c["reviewed"], -(c["cvss"] or 0), c["cve"]))
                for h in ("virtualbox", "kvm", "other")}
        features.append({"feature": name, "expected_on": {"virtualbox": vbox_on, "kvm": kvm_on}, "cves": cves})
    return {"source": Path(path).name, "total_cves": len(rows), "features": features}


def main():
    parser = argparse.ArgumentParser(description="Build Fennec's VM-escape knowledge base")
    parser.add_argument("--check", action="store_true", help="only print the summary")
    args = parser.parse_args()
    if not CSV.exists():
        raise SystemExit(f"Missing file: {CSV}")
    kb = build()
    print(f"{kb['total_cves']} CVEs. For each hypervisor: device expected on?, CVEs (reviewed)")
    for f in kb["features"]:
        cells = [f"{ {True: 'on', False: 'off', None: '?'}[f['expected_on'][h]]:4}"
                 f"{len(f['cves'][h]):4} ({sum(c['reviewed'] for c in f['cves'][h])})" for h in ("virtualbox", "kvm")]
        print(f"{f['feature']:15} virtualbox {cells[0]:14} kvm {cells[1]:14} other {len(f['cves']['other'])}")
    if not args.check:
        config.DATA.mkdir(exist_ok=True)
        OUT.write_text(json.dumps(kb, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
