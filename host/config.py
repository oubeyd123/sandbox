"""Settings for the host side of the sandbox."""

import os
import shutil
import sys
from pathlib import Path

VBOXMANAGE = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if sys.platform != "win32":
    VBOXMANAGE = shutil.which("VBoxManage") or "VBoxManage"

VM_NAME = "windows 10"  # must match the name shown in VirtualBox exactly
SNAPSHOT = "ReadyForAnalysis"
# Names of the older KVM VM with a network, still used by host/kvm/fennec-kvm.sh.
KVM_NAME = "fennec-win10"
KVM_NETWORK = "fennec"
KVM_URI = "qemu:///system"
KVM_BASE = "win10-lite-v1"  # the sealed disk; every run gets a throwaway overlay on it
SBX_ROOT = Path(os.environ.get("SBX_ROOT", "/var/lib/sbx"))  # base/ belongs to root, runs/ to the user

AGENT_API_HOST = "192.168.56.1"  # this PC on the host-only network
AGENT_API_PORT = 8000
DASHBOARD_PORT = 8001  # on 127.0.0.1 only

DATA = Path(__file__).parent / "data"
DB_FILE = DATA / "sandbox.db"
AGENT_TOKEN_FILE = DATA / "agent-token.txt"  # made by guest-setup\build-cd.ps1

TEST_FOLDER = r"C:\TestData"  # in the VM: the folder whose files are watched during an analysis
TIME_LIMIT = 120  # seconds the sample may run
