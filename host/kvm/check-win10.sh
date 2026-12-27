#!/usr/bin/env bash
# Checks if win10-lite can be used by Fennec: Sysmon, renames, the serial port and AppArmor.
#
#     host/kvm/check-win10.sh                    downloads Sysmon from Microsoft
#     host/kvm/check-win10.sh ~/Downloads/Sysmon.zip
#
# It works on a throw-away copy, a VM named sbx-check. win10-lite must be shut down and is not
# changed. The copy has no network. Everything is removed at the end; only the results file stays.
set -euo pipefail

SOURCE=win10-lite
NAME=sbx-check
IMAGES=/var/lib/libvirt/images
DISK=$IMAGES/$NAME.qcow2
CD=$IMAGES/$NAME.iso
SOCKET=/var/lib/libvirt/qemu/$NAME.sock
SYSMON_URL=https://download.sysinternals.com/files/Sysmon.zip
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
GUEST=$HERE/../../guest-setup
RESULTS=$PWD/win10-lite-check.txt

virsh() { command virsh -c qemu:///system "$@"; }
fail() { echo "$*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || fail "Run this as your normal user. It asks for sudo when it needs it."
for tool in virsh qemu-img xorriso python3 curl virt-viewer; do
    command -v "$tool" >/dev/null || fail "'$tool' is missing: sudo apt install libvirt-clients qemu-utils xorriso curl virt-viewer"
done
state=$(LC_ALL=C virsh domstate "$SOURCE") || fail "There is no VM named $SOURCE, or you are not in the libvirt group."
[ "$(echo "$state" | tr -d "\n")" = "shut off" ] || fail "$SOURCE is '$(echo "$state" | tr -d "\n")'. Shut it down first, then run this again."
! virsh dominfo "$NAME" >/dev/null 2>&1 || fail "A VM named $NAME already exists. If it is left from an earlier check: virsh -c qemu:///system destroy $NAME"
sudo -v
for file in "$DISK" "$CD"; do
    ! sudo test -e "$file" || fail "$file already exists. If it is left from an earlier check, delete it first."
done

work=$(mktemp -d)
made=
clean_up() {
    virsh destroy "$NAME" >/dev/null 2>&1 || true
    [ -z "$made" ] || sudo rm -f -- "$DISK" "$CD"
    rm -rf -- "$work"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

zip=${1:-}
if [ -z "$zip" ]; then
    echo "Downloading Sysmon from Microsoft ..."
    zip=$work/Sysmon.zip
    curl -fsSL --proto '=https' --max-time 120 -o "$zip" "$SYSMON_URL"
fi
mkdir "$work/cd" "$work/sysmon"
python3 -I -m zipfile -e "$zip" "$work/sysmon"
# Microsoft has shipped this file as Sysmon64.exe and as sysmon64.exe.
exe=$(find "$work/sysmon" -maxdepth 1 -iname sysmon64.exe -print -quit)
[ -n "$exe" ] || fail "There is no Sysmon64.exe in $zip"
cp "$exe" "$work/cd/Sysmon64.exe"
cp "$GUEST/check/check.cmd" "$GUEST/check/check.ps1" "$GUEST/sysmon-config.xml" "$work/cd/"
echo "Sysmon64.exe SHA-256: $(sha256sum "$work/cd/Sysmon64.exe" | cut -d' ' -f1)"
xorriso -as mkisofs -quiet -J -r -V SBXCHECK -o "$work/check.iso" "$work/cd"

virsh dumpxml --inactive "$SOURCE" > "$work/source.xml"
base=$(python3 -I -c 'import sys, xml.etree.ElementTree as E
print(next(d.find("source").get("file") for d in E.parse(sys.argv[1]).findall("devices/disk") if d.get("device", "disk") == "disk"))' "$work/source.xml")
define_vm() { python3 -I "$HERE/check_win10.py" define "$DISK" "$CD" "$1" < "$work/source.xml" > "$work/test.xml"; }
define_vm "$SOCKET"
link=$SOCKET

made=yes
sudo qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$DISK"
sudo install -m 644 "$work/check.iso" "$CD"
if ! virsh create "$work/test.xml" > "$work/create.txt" 2>&1; then
    cat "$work/create.txt"
    echo "FAIL  The VM did not start with a serial socket. Trying again with a terminal device ..."
    define_vm pty
    virsh create "$work/test.xml" >/dev/null || fail "FAIL  The VM did not start with that either."
    link=$(virsh ttyconsole "$NAME" | tr -d '[:space:]')
else
    echo "PASS  AppArmor lets the VM use a serial socket"
fi

pid=$(sudo cat "/run/libvirt/qemu/$NAME.pid")
echo
echo "The test VM runs as:"
echo "  user:     $(ps -o user= -p "$pid")"
echo "  AppArmor: $(sudo cat "/proc/$pid/attr/current" | tr -d '\0')"
echo "  seccomp:  $(sudo awk '/^Seccomp:/ {print $2}' "/proc/$pid/status") (2 = filter on)"
echo
echo "Now, in the VM's window: open the CD drive SBXCHECK and double-click check.cmd, then answer Yes."
echo "It takes about two minutes. The results appear here."
echo
virt-viewer -c qemu:///system --attach "$NAME" >/dev/null 2>&1 &
sudo python3 -I "$HERE/check_win10.py" listen "$link" "$work/results.txt"
sudo cat "$work/results.txt" > "$RESULTS"
echo "Saved in $RESULTS"
