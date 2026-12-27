#!/usr/bin/env bash
# Prepares the Windows image that Fennec's KVM runs start from. No network card is ever used.
#
#   host/kvm/fennec-kvm.sh check              what is missing on this PC
#   host/kvm/fennec-kvm.sh cd                 download the tools and build the setup CD (normal user)
#   sudo host/kvm/fennec-kvm.sh import        copy win10-lite's disk and define the VM sbx-setup
#        then start sbx-setup, run setup.cmd from the CD, and start it once more to test the logon
#   sudo host/kvm/fennec-kvm.sh seal          make the read-only base image from sbx-setup
#   sudo host/kvm/fennec-kvm.sh remove-setup  delete sbx-setup, its disk copy and its CD
#
# Options: import [SETUP.iso]
#          seal [--replace] [--unproven]   replace an earlier base; accept a setup whose record on
#                                          the serial port is missing or incomplete
# win10-lite is only read. It must be shut down. The root parts ask nothing, so pkexec works too.
set -euo pipefail
export LC_ALL=C
umask 022

SOURCE=win10-lite
SETUP=sbx-setup
IMAGES=/var/lib/libvirt/images
DISK=$IMAGES/$SETUP.qcow2
CD=$IMAGES/$SETUP.iso
SERIAL=$IMAGES/$SETUP-serial.log      # what the VM writes to COM1; readable by everyone
SBX=/var/lib/sbx
BASE_NAME=win10-lite-v1
BASE=$SBX/base/$BASE_NAME.qcow2
RECORD=$SBX/base/$BASE_NAME.json
RUNS=$SBX/runs
VARIANT='Ankh Tech Windows 10 Pro 22H2 "Pro Lite" (unofficial image)'

PYTHON_URL=https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe
PYTHON_SHA=67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb
SYSMON_URL=https://download.sysinternals.com/files/Sysmon.zip
SYSMON_SHA=b77c0b98fc1badcc362d2a11df45f55361d54dc1b73b38e77d29a9bf1dea9b5a  # Sysmon64.exe 15.31
PACKAGES=(psutil==7.2.2 pywin32==312 requests==2.34.2)

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OFFLINE=$ROOT/host/data/offline
ISO=$OFFLINE/sbx-setup.iso

say() { printf '%s\n' "$*"; }
die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }
trap 'printf "STOPPED: line %s failed: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
v() { virsh -c qemu:///system "$@"; }
need_root() { [ "$(id -u)" = 0 ] || die "run '$1' as root (sudo or pkexec)"; }
need_tools() { local t; for t in "$@"; do command -v "$t" >/dev/null || die "'$t' is missing"; done; }
vm_exists() { v dominfo "$1" >/dev/null 2>&1; }
need_off() {
    local state info
    state=$(v domstate "$1" | head -n1) || die "there is no VM named $1"
    [ "$state" = "shut off" ] || die "$1 is '$state'. Shut Windows down inside it first"
    info=$(v dominfo "$1")
    ! grep -q '^Managed save: *yes' <<<"$info" || die "$1 is saved, not shut down: start it, then shut Windows down"
}
free_gb() { df --output=avail -BG "$1" | tail -n1 | tr -dc 0-9; }

# The user who runs Fennec, also when this was started with sudo or pkexec.
caller() {
    local uid=${PKEXEC_UID:-${SUDO_UID:-}}
    if [ -z "$uid" ] && [ -n "${SUDO_USER:-}" ]; then uid=$(id -u "$SUDO_USER"); fi
    if [[ ! $uid =~ ^[0-9]+$ ]] || [ "$uid" = 0 ]; then
        die "the user who runs Fennec is not known: use sudo or pkexec from that user's session"
    fi
    say "$uid:$(id -g "$uid")"
}

# The path of a VM's only hard disk, from its definition.
disk_of() {
    v dumpxml --inactive "$1" | python3 -I -c '
import sys, xml.etree.ElementTree as E
disks = [d for d in E.parse(sys.stdin).findall("devices/disk") if d.get("device", "disk") == "disk"]
if len(disks) != 1 or disks[0].get("type") != "file": sys.exit("this VM does not have exactly one disk file")
print(disks[0].find("source").get("file"))'
}

# A disk that points to another file could make qemu-img read that file.
need_plain_disk() {
    qemu-img info -f qcow2 --output=json "$1" | python3 -I -c '
import json, sys
info = json.load(sys.stdin)
extra = info.get("format-specific", {}).get("data", {}).get("data-file")
if info.get("backing-filename") or extra: sys.exit("the disk depends on another file")' || die "$1 cannot be copied safely"
}

cmd_check() {
    local bad=0 tool state
    for tool in virsh qemu-img xorriso python3 curl; do
        if command -v "$tool" >/dev/null; then say "ok       $tool"; else say "MISSING  $tool"; bad=1; fi
    done
    command -v virt-viewer >/dev/null || say "note     virt-viewer is missing: you will not see the VM's screen"
    if [ -e /dev/kvm ]; then say "ok       /dev/kvm"; else say "MISSING  /dev/kvm: turn on VT-x or AMD-V in the BIOS"; bad=1; fi
    if grep -qsE '^(Y|1)' /sys/module/kvm_{intel,amd}/parameters/nested; then say "WRONG    nested virtualization is on"; bad=1; else say "ok       nested virtualization is off"; fi
    if state=$(v domstate "$SOURCE" 2>/dev/null | head -n1); then
        if [ "$state" = "shut off" ]; then say "ok       $SOURCE is shut off"; else say "WRONG    $SOURCE is '$state': shut it down"; bad=1; fi
    else say "MISSING  the VM $SOURCE, or you are not in the group libvirt"; bad=1; fi
    if [ "$(free_gb /var/lib)" -ge 30 ]; then say "ok       $(free_gb /var/lib) GB free"; else say "WRONG    less than 30 GB free in /var/lib"; bad=1; fi
    if [ -f "$ISO" ]; then say "ok       setup CD"; else say "todo     setup CD: run 'cd'"; fi
    if vm_exists "$SETUP"; then say "ok       $SETUP exists ($(v domstate "$SETUP" | head -n1))"; else say "todo     $SETUP: run 'import'"; fi
    if [ -f "$BASE" ] && [ -f "$RECORD" ]; then say "ok       base image $BASE"; else say "todo     base image: run 'seal'"; fi
    [ "$bad" = 0 ] || die "correct what is MISSING or WRONG, then run this again"
    say "PASSED"
}

# $1: file, $2: address, $3: SHA-256 or empty
download() {
    if [ -s "$1" ] && { [ -z "$3" ] || [ "$(sha256sum <"$1" | cut -d' ' -f1)" = "$3" ]; }; then return; fi
    say "      downloading $(basename "$1")"
    curl -fsSL --proto '=https' --max-time 600 -o "$1.partial" "$2" || die "could not download $2"
    if [ -n "$3" ] && [ "$(sha256sum <"$1.partial" | cut -d' ' -f1)" != "$3" ]; then
        rm -f "$1.partial"; die "$2 does not have the expected SHA-256"
    fi
    mv -f "$1.partial" "$1"
}

cmd_cd() {
    [ "$(id -u)" != 0 ] || die "run 'cd' as your normal user, not as root"
    need_tools xorriso python3 curl sha256sum
    local python=${FENNEC_PYTHON:-$ROOT/host/.venv/bin/python} files=$OFFLINE/cd file package name hash
    [ -x "$python" ] || python=$(command -v python3)
    mkdir -p "$OFFLINE/wheels"

    say "[1/3] Files from the internet"
    download "$OFFLINE/python-3.12.10-amd64.exe" "$PYTHON_URL" "$PYTHON_SHA"
    download "$OFFLINE/Sysmon.zip" "$SYSMON_URL" ""
    for package in "${PACKAGES[@]}"; do
        name=${package/==/-}
        if ! compgen -G "$OFFLINE/wheels/$name-*.whl" >/dev/null; then
            "$python" -m pip download -q --disable-pip-version-check --only-binary=:all: --platform win_amd64 \
                --python-version 3.12 --implementation cp -d "$OFFLINE/wheels" "${PACKAGES[@]}" || die "pip could not download the packages"
            break
        fi
    done

    say "[2/3] Contents of the CD"
    rm -rf -- "$files"
    mkdir -p "$files/agent" "$files/wheels"
    cp "$OFFLINE/python-3.12.10-amd64.exe" "$files/"
    cp "$OFFLINE"/wheels/*.whl "$files/wheels/"
    # The name in Microsoft's archive has been written with and without capitals.
    python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    names = [n for n in z.namelist() if n.lower() == "sysmon64.exe"]
    if len(names) != 1: sys.exit("Sysmon.zip does not hold sysmon64.exe")
    open(sys.argv[2], "wb").write(z.read(names[0]))' "$OFFLINE/Sysmon.zip" "$files/Sysmon64.exe"
    hash=$(sha256sum <"$files/Sysmon64.exe" | cut -d' ' -f1)
    [ "$hash" = "$SYSMON_SHA" ] || say "WARNING: Microsoft has published another Sysmon than 15.31 ($hash). Windows still checks its signature."
    for file in setup.cmd setup-all.ps1 setup.ps1 sysmon.ps1 defender.ps1 install-agent.ps1 prepare-snapshot.ps1 sysmon-config.xml; do
        cp "$ROOT/guest-setup/$file" "$files/"
    done
    for file in "$ROOT"/agent/*.py; do case "$file" in */test_*) ;; *) cp "$file" "$files/agent/";; esac; done
    printf '{"channel": "serial", "sysmon_service": "SvcHelper64"}\n' > "$files/agent/config.json"
    python3 -I - "$files" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
files = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
         for p in sorted(root.rglob("*")) if p.is_file()}
(root / "hashes.json").write_text(json.dumps({"files": files}, indent=1) + "\n")
PY

    say "[3/3] $ISO"
    xorriso -as mkisofs -quiet -J -r -V SBXSETUP -o "$ISO.partial" "$files"
    mv -f "$ISO.partial" "$ISO"
    say "PASSED: $(sha256sum "$ISO")"
}

# The same devices as the definition of a run, so Windows finds no new hardware there. Different:
# a restart is allowed, and COM1 goes to a file.
setup_xml() {
    cat <<XML
<domain type='kvm'>
  <name>$SETUP</name>
  <memory unit='GiB'>2</memory>
  <currentMemory unit='GiB'>2</currentMemory>
  <vcpu placement='static'>1</vcpu>
  <os><type arch='x86_64' machine='pc-q35-10.2'>hvm</type><boot dev='hd'/></os>
  <features>
    <acpi/><apic/>
    <hyperv mode='custom'>
      <relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/><vpindex state='on'/>
      <runtime state='on'/><synic state='on'/><stimer state='on'/><frequencies state='on'/>
      <tlbflush state='on'/><ipi state='on'/><evmcs state='off'/><avic state='on'/>
    </hyperv>
    <vmport state='off'/>
  </features>
  <cpu mode='host-passthrough' check='none' migratable='on'><feature policy='disable' name='$1'/></cpu>
  <clock offset='localtime'>
    <timer name='rtc' tickpolicy='catchup'/><timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/><timer name='hypervclock' present='yes'/>
  </clock>
  <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>
  <pm><suspend-to-mem enabled='no'/><suspend-to-disk enabled='no'/></pm>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/><source file='$DISK'/><target dev='sda' bus='sata'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/><source file='$CD'/><target dev='sdb' bus='sata'/><readonly/>
    </disk>
    <controller type='usb' index='0' model='none'/>
    <serial type='file'>
      <source path='$SERIAL' append='on'/><target type='isa-serial' port='0'><model name='isa-serial'/></target>
    </serial>
    <input type='mouse' bus='ps2'/><input type='keyboard' bus='ps2'/>
    <graphics type='vnc'><listen type='none'/></graphics>
    <audio id='1' type='none'/>
    <video><model type='vga' vram='16384' heads='1' primary='yes'/></video>
    <memballoon model='none'/>
  </devices>
  <seclabel type='dynamic' model='apparmor' relabel='yes'/>
</domain>
XML
}

cmd_import() {
    need_root import
    need_tools virsh qemu-img python3
    local iso=${1:-$ISO} source before xml file feature=vmx
    [ -f "$iso" ] || die "there is no setup CD at $iso: run 'cd' first, as your normal user"
    need_off "$SOURCE"
    ! vm_exists "$SETUP" || die "the VM $SETUP already exists. To start over: 'remove-setup', then 'import'"
    for file in "$DISK" "$CD" "$SERIAL"; do [ ! -e "$file" ] || die "$file already exists. Run 'remove-setup' first"; done
    [ "$(free_gb "$IMAGES")" -ge 30 ] || die "less than 30 GB free in $IMAGES"
    source=$(disk_of "$SOURCE") || die "the disk of $SOURCE was not found"
    [ -f "$source" ] || die "$source does not exist"
    need_plain_disk "$source"

    say "[1/3] Copy of $source as it is now (some minutes)"
    before=$(stat -c '%s %Y' "$source")
    rm -f -- "$DISK.partial"
    qemu-img convert -f qcow2 -O qcow2 "$source" "$DISK.partial" || { rm -f -- "$DISK.partial"; die "the disk could not be copied"; }
    [ "$(stat -c '%s %Y' "$source")" = "$before" ] || { rm -f -- "$DISK.partial"; die "$source changed during the copy"; }
    mv "$DISK.partial" "$DISK"
    chmod 600 "$DISK"

    say "[2/3] Setup CD and serial log"
    install -m 644 "$iso" "$CD"
    install -m 644 /dev/null "$SERIAL"

    say "[3/3] The VM $SETUP"
    ! grep -q AuthenticAMD /proc/cpuinfo || feature=svm
    xml=$(mktemp)
    setup_xml "$feature" > "$xml"
    if ! v define --validate "$xml"; then
        rm -f -- "$xml" "$DISK" "$CD" "$SERIAL"
        die "libvirt refused the VM; the copy was removed"
    fi
    rm -f -- "$xml"
    say "PASSED. Next, as your normal user:"
    say "  virsh -c qemu:///system start $SETUP && virt-viewer -c qemu:///system --attach $SETUP"
    say "In Windows: open the CD drive SBXSETUP, double-click setup.cmd, answer Yes."
    say "Progress: tail -f $SERIAL"
}

# Reads what the VM wrote to COM1 and prints the record of the base image. All of it is untrusted.
# Arguments: log, base name, disk, its SHA-256, source, variant, 1 to accept an incomplete setup
make_record() {
    python3 -I - "$@" <<'PY'
import datetime, json, os, re, sys
log, name, disk, sha256, source, variant, unproven = sys.argv[1:]

def plain(value, limit=200):
    return re.sub(r"[^\x20-\x7e\u00a1-\u024f]", " ", str(value))[:limit]

image, finished, started = {}, None, False
try:
    with open(log, "rb") as file:
        file.seek(max(0, os.path.getsize(log) - 16_000_000))
        for line in file:
            try:
                item = json.loads(line.decode("utf-8"))
                if item.get("check") == "image" and isinstance(item["data"], dict):
                    image = item["data"]
                elif item.get("check") == "done":
                    finished, started = item["data"].get("ok") is True, False
                elif item.get("type") == "hello":
                    started = True  # the agent spoke after the setup had ended
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                continue
except OSError as error:
    print(f"note: {error}", file=sys.stderr)
problems = []
if finished is not True or not image:
    problems.append("the setup did not report its end: run setup.cmd in sbx-setup until it says PASSED")
elif not started:
    problems.append("the agent has not started by itself yet: start sbx-setup once more, touch nothing for "
                    "4 minutes, then shut it down (virsh -c qemu:///system shutdown sbx-setup)")
for text in problems:
    print(("WARNING: " if unproven == "1" else "") + text, file=sys.stderr)
if problems and unproven != "1":
    sys.exit(3)
if sha256 == "-":
    sys.exit(0)
defender = image.get("defender") if isinstance(image.get("defender"), dict) else {}
tools = image.get("tools") if isinstance(image.get("tools"), dict) else {}
info = os.stat(disk)
print(json.dumps({
    "name": name, "sha256": sha256, "size": info.st_size, "mtime_ns": info.st_mtime_ns, "source": source,
    "windows_build": plain(image.get("windows_build") or "not known", 40), "variant": variant,
    "defender": f"service {plain(defender.get('service', 'not known'), 40)}, "
                f"real-time protection {plain(defender.get('realtime', 'not known'), 40)}",
    "tools": {plain(k, 40): plain(v) for k, v in list(tools.items())[:20]},
    "edition": plain(image.get("edition") or "not known", 60),
    "setup_warnings": [plain(w, 300) for w in (image.get("warnings") or [])[:20]]
                      if isinstance(image.get("warnings"), list) else [],
    "setup_problems": problems,
    "sealed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=1))
PY
}

cmd_seal() {
    need_root seal
    need_tools virsh qemu-img python3 sha256sum
    local replace=0 unproven=0 owner hash names
    while [ $# -gt 0 ]; do
        case "$1" in --replace) replace=1;; --unproven) unproven=1;; *) die "unknown option for seal: $1";; esac
        shift
    done
    owner=$(caller) || exit 1
    need_off "$SETUP"
    [ "$(disk_of "$SETUP")" = "$DISK" ] || die "$SETUP does not use $DISK"
    need_plain_disk "$DISK"
    if [ -e "$BASE" ] || [ -e "$RECORD" ]; then
        [ "$replace" = 1 ] || die "$BASE already exists. To make it again: seal --replace"
        names=$(v list --all --name)
        ! grep -qE '^sbx-[0-9]+$' <<<"$names" || die "a run still exists; end it before the base is replaced"
    fi
    make_record "$SERIAL" "$BASE_NAME" "$DISK" - "$SOURCE" "$VARIANT" "$unproven" || die "not sealed (see above). To seal anyway: seal --unproven"
    install -d -o root -g root -m 755 "$SBX" "$SBX/base"
    install -d -o "${owner%:*}" -g "${owner#*:}" -m 711 "$RUNS"
    [ "$(free_gb "$SBX")" -ge 25 ] || die "less than 25 GB free in $SBX"

    say "[1/3] One flat file (some minutes)"
    rm -f -- "$BASE.partial" "$RECORD.partial"
    qemu-img convert -f qcow2 -O qcow2 "$DISK" "$BASE.partial" || { rm -f -- "$BASE.partial"; die "the disk could not be copied"; }
    chown root:root "$BASE.partial"
    chmod 444 "$BASE.partial"
    sync "$BASE.partial"

    say "[2/3] SHA-256"
    hash=$(sha256sum <"$BASE.partial" | cut -d' ' -f1)
    make_record "$SERIAL" "$BASE_NAME" "$BASE.partial" "$hash" "$SOURCE" "$VARIANT" "$unproven" > "$RECORD.partial" 2>/dev/null
    chmod 444 "$RECORD.partial"

    say "[3/3] In place"
    rm -f -- "$RECORD"  # first: without its record a base is never used
    mv -f "$BASE.partial" "$BASE"
    mv -f "$RECORD.partial" "$RECORD"
    sync "$BASE" "$RECORD" "$SBX/base"
    cat "$RECORD"
    say "PASSED: $BASE is sealed. $SETUP is no longer needed: 'remove-setup' deletes it."
}

cmd_remove_setup() {
    need_root remove-setup
    need_tools virsh
    if vm_exists "$SETUP"; then
        need_off "$SETUP"
        v undefine "$SETUP" >/dev/null
    fi
    rm -f -- "$DISK" "$DISK.partial" "$CD" "$SERIAL" "$SERIAL".[0-9]
    say "PASSED: $SETUP and its files are gone. $SOURCE was not touched."
}

usage() { sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

main() {
    local command=${1:-}; [ $# = 0 ] || shift
    case "$command" in
        check|cd|import|seal) "cmd_$command" "$@";;
        remove-setup) cmd_remove_setup;;
        *) usage; exit 2;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
