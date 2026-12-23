"""Settings for the host side of the sandbox."""

from pathlib import Path

VBOXMANAGE = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

VM_NAME = "windows 10"  # must match the name shown in VirtualBox exactly
SNAPSHOT = "ReadyForAnalysis"

AGENT_API_HOST = "192.168.56.1"  # this PC on the host-only network
AGENT_API_PORT = 8000
DASHBOARD_PORT = 8001  # on 127.0.0.1 only

DATA = Path(__file__).parent / "data"
DB_FILE = DATA / "sandbox.db"
AGENT_TOKEN_FILE = DATA / "agent-token.txt"  # made by guest-setup\build-cd.ps1

TEST_FOLDER = r"C:\TestData"  # in the VM: the folder whose files are watched during an analysis
TIME_LIMIT = 120  # seconds the sample may run
