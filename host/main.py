"""Starts the sandbox host: the agent API and the dashboard.

    .venv\\Scripts\\python main.py

Then open http://127.0.0.1:8001 and drop an .exe there to scan it. Stop it with Ctrl+C.
"""

import argparse
import asyncio
import errno
import socket
import sys

import uvicorn

import agent_api
import config
import dashboard_api
import fakenet
import live
import rules
import vms
from db import Database
from orchestrator import Orchestrator
from scanner import Scanner
from vm import VMError


def event_store(db, broadcaster, detector):
    """Saves events written on this PC (the fake internet) exactly like events from the agent."""
    def store(analysis_id, events):
        stored = db.add_events(analysis_id, events)
        if stored:
            broadcaster.publish(analysis_id, {"type": "events", "events": stored})
            found = detector.feed(analysis_id, stored)
            if found:
                broadcaster.publish(analysis_id, {"type": "detections", **found})
    return store


def clean_up(unfinished):
    """After a crash the VM may still be running a sample: switch it off and make it clean again.

    Returns why that failed, or None. VirtualBox's VM is left as it is; the next scan resets it.
    """
    if not any(row["vm"] == "kvm" for row in unfinished):
        return None
    print("The last scan was interrupted; resetting its VM", flush=True)
    try:
        vms.ALL["kvm"].restore()
    except VMError as error:
        print(f"The VM could not be reset: {error}", flush=True)
        return f"The VM could not be reset after an interrupted scan: {error}"
    return None


def build(db_path, dashboard_port=config.DASHBOARD_PORT, scans=None, agent_host=config.AGENT_API_HOST):
    """Returns (agent app, dashboard app, database, broadcaster).

    scans: options for the Orchestrator, to let the dashboard start scans.
    The fake internet is on agent_app.state.fake_internet, for an Orchestrator made elsewhere.
    """
    try:
        token = config.AGENT_TOKEN_FILE.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        token = ""
    if not token:
        sys.exit("No agent token yet. Run guest-setup\\build-cd.ps1 first.")
    db = Database(db_path)
    db.end_monitoring()  # sessions from an earlier run cannot receive events any more
    blocked = clean_up(db.fail_unfinished("Interrupted: Fennec was closed or crashed during the analysis"))
    broadcaster = live.Broadcaster()
    detector = rules.Detector(db)
    fake = fakenet.FakeInternet(event_store(db, broadcaster, detector), host=agent_host)
    if not fake.certs.make_ca():
        print("Fake internet: OpenSSL not found (on Windows it comes with Git), so HTTPS will only "
              "show server names.", flush=True)
    scanner = None
    if scans is not None:
        orchestrator = Orchestrator(db, broadcaster, say=lambda text: print(text, flush=True),
                                       fakenet=fake, **scans)
        orchestrator.blocked = blocked
        scanner = Scanner(orchestrator)
    agent_app = agent_api.create_app(db, broadcaster, token, detector)
    agent_app.state.fake_internet = fake
    return agent_app, dashboard_api.create_app(db, broadcaster, scanner, dashboard_port), db, broadcaster


def check_free(host, port, what):
    """Exit with a plain message if the address cannot be used, instead of a long traceback."""
    with socket.socket() as probe:
        try:
            probe.bind((host, port))
        except OSError as error:
            if error.errno == errno.EADDRINUSE or getattr(error, "winerror", None) == 10048:
                sys.exit(f"Port {port} is already in use, so the {what} cannot start.\n"
                         "Another copy of main.py is probably still running: close that window "
                         "(or press Ctrl+C in it) and try again.")
            if getattr(error, "winerror", None) == 10049:
                sys.exit(f"This PC has no address {host}, so the {what} cannot start.\n"
                         "Check that the VirtualBox host-only network adapter is up.")
            if error.errno == errno.EADDRNOTAVAIL:
                sys.exit(f"This PC has no address {host}, so the {what} cannot start.\n"
                         "The VM's network is off. For KVM: sudo host/kvm/fennec-kvm.sh network")
            raise


async def serve(agent_app, dashboard_app, agent_host, agent_port, dashboard_port):
    servers = [
        uvicorn.Server(uvicorn.Config(agent_app, host=agent_host, port=agent_port,
                                      log_level="warning", ws="none")),
        uvicorn.Server(uvicorn.Config(dashboard_app, host="127.0.0.1", port=dashboard_port,
                                      log_level="warning")),
    ]
    print(f"Agent API on http://{agent_host}:{agent_port}")
    print(f"Dashboard on http://127.0.0.1:{dashboard_port}  (Ctrl+C stops)", flush=True)
    await asyncio.gather(*(server.serve() for server in servers))


def main():
    parser = argparse.ArgumentParser(description="Fennec, a local malware sandbox")
    parser.add_argument("--agent-host", default=config.AGENT_API_HOST)
    parser.add_argument("--agent-port", type=int, default=config.AGENT_API_PORT)
    parser.add_argument("--dashboard-port", type=int, default=config.DASHBOARD_PORT)
    parser.add_argument("--db", default=str(config.DB_FILE))
    parser.add_argument("--vm", choices=list(vms.ALL), default=vms.default(),
                        help="hypervisor chosen at the start (default here: %(default)s)")
    parser.add_argument("--headless", action="store_true", help="scan without a VM window")
    parser.add_argument("--no-vm", action="store_true", help="do not control any VM (simulator tests)")
    args = parser.parse_args()
    config.DATA.mkdir(exist_ok=True)
    check_free(args.agent_host, args.agent_port, "agent API")
    check_free("127.0.0.1", args.dashboard_port, "dashboard")
    agent_app, dashboard_app, _, _ = build(
        args.db, args.dashboard_port, {"use_vm": not args.no_vm, "headless": args.headless, "vm": vms.ALL[args.vm]}, args.agent_host)
    try:
        asyncio.run(serve(agent_app, dashboard_app, args.agent_host, args.agent_port,
                          args.dashboard_port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
