#!/usr/bin/env bash
# Makes and prepares Fennec's lab VM for KVM on Linux. What hide-vm, harden-pc, build-cd and
# finish-snapshot do for VirtualBox on Windows. Guide: docs/kvm.md
#
#   sudo host/kvm/fennec-kvm.sh check              what is missing on this PC
#   sudo host/kvm/fennec-kvm.sh network            the closed network, its firewall, the fake internet's ports
#   sudo host/kvm/fennec-kvm.sh create WINDOWS.iso the VM, with a real PC's hardware names
#   sudo host/kvm/fennec-kvm.sh internet on|off    real internet, only to install Python and Sysmon
#   sudo host/kvm/fennec-kvm.sh cd                 build the setup CD and put it in the VM
#   sudo host/kvm/fennec-kvm.sh finish             close everything and take the clean snapshot
set -euo pipefail
export LC_ALL=C

VM=fennec-win10          # these three: same as host/config.py
NET=fennec
SNAPSHOT=ReadyForAnalysis
BRIDGE=virbr-fennec
HOST_IP=192.168.56.1
IMAGES=/var/lib/libvirt/images
DISK=$IMAGES/$VM.qcow2
SETUP_ISO=$IMAGES/fennec-setup.iso
MEMORY=${FENNEC_MEMORY:-4096}   # MB
CPUS=${FENNEC_CPUS:-4}
DISK_GB=${FENNEC_DISK_GB:-100}  # grows as it fills
# Same list as fakenet.py and harden-pc.ps1: 8000 is the agent, the rest the fake internet.
OPEN_TCP="21, 25, 80, 110, 143, 443, 465, 587, 993, 995, 1080, 1337, 4444, 5555, 6667, 8000, 8080, 8443, 8888, 9001, 31337"

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
DATA=$ROOT/host/data
PYTHON=$ROOT/host/.venv/bin/python

say() { printf '%s\n' "$*"; }
die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }
# Reads all its input: 'grep -q' stops early, which pipefail can take for a failure.
has() { grep "$@" >/dev/null; }
v() { virsh -c qemu:///system "$@"; }
as_user() { if [ -n "${SUDO_USER:-}" ]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi; }
need_root() { [ "$(id -u)" = 0 ] || die "run it with sudo"; }
vm_exists() { v dominfo "$VM" >/dev/null 2>&1; }
need_vm() { vm_exists || die "the VM $VM does not exist yet: run 'create' first"; }
need_off() {
    [ "$(v domstate "$VM" | head -n1)" = "shut off" ] || die "shut Windows down from inside the VM first"
    ! v dominfo "$VM" | has '^Managed save: *yes' || die "the VM is saved, not shut down: start it, then shut Windows down"
}
iso_tool() { command -v xorriso || command -v genisoimage || command -v mkisofs || true; }

cmd_check() {
    local bad=0 tool
    for tool in virsh qemu-img nft openssl; do
        if command -v "$tool" >/dev/null; then say "ok       $tool"; else say "MISSING  $tool"; bad=1; fi
    done
    if [ -n "$(iso_tool)" ]; then say "ok       CD writer"; else say "MISSING  xorriso (or genisoimage)"; bad=1; fi
    if [ -e /dev/kvm ]; then say "ok       /dev/kvm"; else say "MISSING  /dev/kvm: turn on AMD-V / VT-x in the BIOS"; bad=1; fi
    if command -v virsh >/dev/null && v version >/dev/null 2>&1; then say "ok       libvirt answers"; else say "MISSING  libvirt service: systemctl enable --now libvirtd"; bad=1; fi
    if [ -x "$PYTHON" ]; then say "ok       host/.venv"; else say "MISSING  host/.venv: see docs/kvm.md"; bad=1; fi
    if [ -f "$ROOT/dashboard/dist/index.html" ]; then say "ok       dashboard/dist"; else say "MISSING  dashboard/dist: copy it, or run 'npm install && npm run build' in dashboard"; bad=1; fi
    command -v virt-viewer >/dev/null || say "note     virt-viewer is missing: you will not see the VM's screen"
    if [ -n "${SUDO_USER:-}" ] && ! id -nG "$SUDO_USER" | grep -qw libvirt; then
        say "MISSING  $SUDO_USER is not in the group libvirt: usermod -aG libvirt $SUDO_USER, then log in again"; bad=1
    fi
    [ "$bad" = 0 ] && say "PASSED" || die "install what is missing, then run this again"
}

cmd_network() {
    command -v nft >/dev/null || die "nft is missing (package nftables)"
    local other
    other=$(ip -o -4 addr show | awk -v ip="$HOST_IP/" -v br="$BRIDGE" 'index($4, ip) == 1 && $2 != br { print $2 }')
    [ -z "$other" ] || die "$HOST_IP is already used by $other (VirtualBox's host-only network?). Remove that network first"

    say "[1/4] Firewall: the VM reaches only the agent port and the fake internet"
    # Before the network, so it is never open. A drop is final whatever other firewalls allow.
    cat > /etc/fennec-firewall.nft <<NFT
table inet fennec
delete table inet fennec
table inet fennec {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname "$BRIDGE" jump from_vm
    }
    chain from_vm {
        ct state established,related accept
        udp dport 67 accept
        ip daddr $HOST_IP tcp dport { $OPEN_TCP } accept
        ip daddr $HOST_IP udp dport 53 accept
        ip daddr $HOST_IP icmp type echo-request accept
        drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname "$BRIDGE" drop
        oifname "$BRIDGE" drop
    }
    chain output {
        type filter hook output priority -10; policy accept;
        oifname "$BRIDGE" jump to_vm
    }
    chain to_vm {
        ct state established,related accept
        udp sport 67 accept
        drop
    }
}
NFT
    nft -f /etc/fennec-firewall.nft
    cat > /etc/systemd/system/fennec-firewall.service <<UNIT
[Unit]
Description=Fennec: firewall around the lab VM
After=nftables.service firewalld.service ufw.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f /etc/fennec-firewall.nft

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet fennec-firewall.service
    local zone=""
    if systemctl is-active --quiet firewalld; then zone=" zone='trusted'"; fi  # the table above still limits it
    if command -v ufw >/dev/null && ufw status | has '^Status: active'; then ufw allow in on "$BRIDGE" >/dev/null; fi

    say "[2/4] Let Fennec use the low ports (21 to 995) without root"
    say 'net.ipv4.ip_unprivileged_port_start = 21' > /etc/sysctl.d/90-fennec.conf
    sysctl -q -p /etc/sysctl.d/90-fennec.conf

    say "[3/4] Closed network: no way out, this PC is its gateway and DNS server"
    local xml; xml=$(mktemp)
    cat > "$xml" <<XML
<network xmlns:dnsmasq='http://libvirt.org/schemas/network/dnsmasq/1.0'>
  <name>$NET</name>
  <bridge name='$BRIDGE'$zone stp='on' delay='0'/>
  <dns enable='no'/>
  <ip address='$HOST_IP' netmask='255.255.255.0'>
    <dhcp><range start='192.168.56.101' end='192.168.56.200'/></dhcp>
  </ip>
  <dnsmasq:options>
    <dnsmasq:option value='dhcp-option=3,$HOST_IP'/>
    <dnsmasq:option value='dhcp-option=6,$HOST_IP'/>
  </dnsmasq:options>
</network>
XML
    if v net-info "$NET" >/dev/null 2>&1; then
        if vm_exists; then need_off; fi
        if v net-info "$NET" | has '^Active: *yes'; then v net-destroy "$NET" >/dev/null; fi  # stops it only
        v net-undefine "$NET" >/dev/null
    fi
    v net-define "$xml" >/dev/null
    rm -f "$xml"
    v net-start "$NET" >/dev/null
    v net-autostart "$NET" >/dev/null

    say "[4/4] Check"
    ip -4 addr show "$BRIDGE" | has "$HOST_IP/24" || die "the bridge $BRIDGE did not get $HOST_IP"
    nft list table inet fennec >/dev/null
    say "PASSED: the network $NET is on"
}

random() { LC_ALL=C tr -dc "$1" < /dev/urandom 2>/dev/null | head -c "$2" || true; }

domain_xml() {  # $1: the Windows CD
    local tag mac serial
    tag=$(random 'A-Z0-9' 7)
    serial="S3Z2NB0K$(random '0-9' 6)X"
    mac="00:1b:21:$(random '0-9a-f' 2):$(random '0-9a-f' 2):$(random '0-9a-f' 2)"  # an Intel card
    local iso; iso=$(printf '%s' "$1" | sed "s/&/\&amp;/g; s/</\&lt;/g; s/'/\&apos;/g")
    # No USB, sound, shared clipboard, guest agent or memory balloon: fewer devices to attack or to spot.
    # BIOS boot, because snapshots of a UEFI VM do not work with every libvirt version.
    cat <<XML
<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>$VM</name>
  <memory unit='MiB'>$MEMORY</memory>
  <vcpu>$CPUS</vcpu>
  <sysinfo type='smbios'>
    <bios><entry name='vendor'>Dell Inc.</entry><entry name='version'>1.21.0</entry><entry name='date'>08/23/2023</entry></bios>
    <system><entry name='manufacturer'>Dell Inc.</entry><entry name='product'>OptiPlex 7070</entry><entry name='version'>1.0</entry><entry name='serial'>$tag</entry><entry name='sku'>085A</entry><entry name='family'>OptiPlex</entry></system>
    <baseBoard><entry name='manufacturer'>Dell Inc.</entry><entry name='product'>0YNVJG</entry><entry name='serial'>/$tag/CN7016</entry></baseBoard>
    <chassis><entry name='manufacturer'>Dell Inc.</entry><entry name='serial'>$tag</entry></chassis>
  </sysinfo>
  <os><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/><boot dev='cdrom'/><smbios mode='sysinfo'/></os>
  <features><acpi/><apic/><kvm><hidden state='on'/></kvm></features>
  <cpu mode='host-passthrough' check='none'>
    <topology sockets='1' cores='$CPUS' threads='1'/>
    <feature policy='disable' name='hypervisor'/>
  </cpu>
  <clock offset='localtime'><timer name='rtc' tickpolicy='catchup'/><timer name='pit' tickpolicy='delay'/><timer name='hpet' present='no'/></clock>
  <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>
  <devices>
    <disk type='file' device='disk'><driver name='qemu' type='qcow2' discard='unmap'/><source file='$DISK'/><target dev='sda' bus='sata'/><serial>$serial</serial></disk>
    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='$iso'/><target dev='sdb' bus='sata'/><readonly/></disk>
    <controller type='usb' model='none'/>
    <interface type='network'><source network='$NET'/><mac address='$mac'/><model type='e1000e'/></interface>
    <input type='mouse' bus='ps2'/><input type='keyboard' bus='ps2'/>
    <graphics type='vnc' autoport='yes' listen='127.0.0.1'/>
    <video><model type='vga' vram='65536'/></video>
    <memballoon model='none'/>
  </devices>
  <qemu:commandline>
    <qemu:arg value='-global'/><qemu:arg value='ide-hd.model=Samsung SSD 860 EVO 500GB'/>
    <qemu:arg value='-global'/><qemu:arg value='ide-cd.model=HL-DT-ST DVD+-RW GU90N'/>
  </qemu:commandline>
</domain>
XML
}

cmd_create() {
    [ $# = 1 ] || die "usage: create WINDOWS.iso"
    [ -f "$1" ] || die "no such file: $1"
    ! vm_exists || die "the VM $VM already exists; this never replaces it"
    [ ! -e "$DISK" ] || die "$DISK already exists; move it away first"
    v net-info "$NET" 2>/dev/null | has '^Active: *yes' || die "run 'network' first"
    local iso xml; iso=$IMAGES/fennec-windows.iso; xml=$(mktemp)
    say "[1/3] Copy the Windows CD to where libvirt may read it"
    [ "$(realpath "$1")" = "$iso" ] || cp "$1" "$iso"
    say "[2/3] Disk of $DISK_GB GB (takes only what Windows fills)"
    qemu-img create -q -f qcow2 "$DISK" "${DISK_GB}G"
    say "[3/3] The VM: $CPUS processors, $MEMORY MB"
    domain_xml "$iso" > "$xml"
    v define "$xml" >/dev/null || { rm -f "$DISK" "$xml"; die "libvirt refused the VM; the empty disk was removed"; }
    rm -f "$xml"
    say "PASSED. Install Windows 10:  virsh -c qemu:///system start $VM; virt-viewer -c qemu:///system $VM"
}

cmd_internet() {
    need_vm; need_off
    local macs mac
    macs=$(v domiflist "$VM" --inactive | awk '$2 == "network" && $3 == "default" { print $5 }')
    case "${1:-}" in
        on)
            [ -z "$macs" ] || { say "Already on."; return; }
            v net-info default 2>/dev/null | has '^Active: *yes' || v net-start default >/dev/null || die "libvirt's network 'default' cannot start"
            v attach-interface "$VM" network default --model e1000e --config >/dev/null
            say "Internet is ON for the setup. Run 'internet off' or 'finish' before any scan.";;
        off)
            for mac in $macs; do v detach-interface "$VM" network --mac "$mac" --config >/dev/null; done
            say "Internet is off.";;
        *) die "usage: internet on|off";;
    esac
}

cmd_cd() {
    need_vm
    [ -x "$PYTHON" ] || die "host/.venv is missing: see docs/kvm.md"
    local tool files token file; tool=$(iso_tool); files=$DATA/cd; token=$DATA/agent-token.txt
    [ -n "$tool" ] || die "xorriso is missing"
    as_user mkdir -p "$DATA"
    # The token is made once and kept, so an agent already in the VM keeps working.
    [ -s "$token" ] || as_user "$PYTHON" -c 'import secrets, sys; open(sys.argv[1], "w").write(secrets.token_hex(16))' "$token"
    chmod 600 "$token"
    as_user "$PYTHON" "$ROOT/host/fakenet.py" make-ca >/dev/null || true
    rm -rf "$files"
    as_user mkdir -p "$files/agent"
    for file in setup.ps1 sysmon-config.xml install-agent.ps1 prepare-snapshot.ps1 network.ps1 update-vm.ps1; do cp "$ROOT/guest-setup/$file" "$files/"; done
    for file in "$ROOT"/agent/*.py; do case "$file" in */test_*) ;; *) cp "$file" "$files/agent/";; esac; done
    if [ -f "$DATA/fakenet/ca.crt" ]; then cp "$DATA/fakenet/ca.crt" "$files/fakenet-ca.crt"; else say "note: no certificate, so HTTPS will show server names only"; fi
    printf '{"host_url": "http://%s:8000", "token": "%s", "sysmon_service": "SvcHelper64"}\n' "$HOST_IP" "$(tr -d '\r\n' < "$token")" > "$files/agent/config.json"
    v change-media "$VM" sdb --eject --force >/dev/null 2>&1 || true  # an empty drive is fine
    if [ "$(basename "$tool")" = xorriso ]; then set -- "$tool" -as mkisofs; else set -- "$tool"; fi
    "$@" -quiet -J -r -V SANDBOX -o "$SETUP_ISO" "$files"
    v change-media "$VM" sdb "$SETUP_ISO" --insert --force >/dev/null
    say "PASSED: the setup CD is in the VM's drive D:"
}

cmd_finish() {
    need_vm; need_off
    say "[1/3] Eject the CD, cut the internet"
    v change-media "$VM" sdb --eject --config >/dev/null 2>&1 || true
    if v domblklist "$VM" --inactive | awk '$1 == "sdb"' | has '\.iso'; then die "the CD is still in the drive"; fi
    cmd_internet off
    say "[2/3] Replace the snapshot $SNAPSHOT"
    if v snapshot-list "$VM" --name | has -x "$SNAPSHOT"; then v snapshot-delete "$VM" "$SNAPSHOT" >/dev/null; fi
    v snapshot-create-as "$VM" "$SNAPSHOT" 'Clean state for analyses' >/dev/null
    say "[3/3] Check"
    v snapshot-list "$VM" --name | has -x "$SNAPSHOT" || die "the snapshot was not made"
    say "PASSED. The clean snapshot is ready; the scan page should show no warnings."
}

usage() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

main() {
    local command=${1:-}; [ $# = 0 ] || shift
    case "$command" in
        check|network|create|internet|cd|finish) need_root; "cmd_$command" "$@";;
        *) usage; exit 2;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
