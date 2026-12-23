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
import live
from db import Database
from orchestrator import Orchestrator
from scanner import Scanner


def build(db_path, dashboard_port=config.DASHBOARD_PORT, scans=None):
    """Returns (agent app, dashboard app, database, broadcaster).

    scans: options for the Orchestrator, to let the dashboard start scans.
    """
    try:
        token = config.AGENT_TOKEN_FILE.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        token = ""
    if not token:
        sys.exit("No agent token yet. Run guest-setup\\build-cd.ps1 first.")
    db = Database(db_path)
    db.end_monitoring()  # sessions from an earlier run cannot receive events any more
    db.fail_unfinished("Interrupted: the sandbox was closed during the analysis")
    broadcaster = live.Broadcaster()
    scanner = None
    if scans is not None:
        scanner = Scanner(Orchestrator(db, broadcaster, say=lambda text: print(text, flush=True), **scans))
    return (agent_api.create_app(db, broadcaster, token),
            dashboard_api.create_app(db, broadcaster, scanner, dashboard_port), db, broadcaster)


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
    parser = argparse.ArgumentParser(description="Sandbox host")
    parser.add_argument("--agent-host", default=config.AGENT_API_HOST)
    parser.add_argument("--agent-port", type=int, default=config.AGENT_API_PORT)
    parser.add_argument("--dashboard-port", type=int, default=config.DASHBOARD_PORT)
    parser.add_argument("--db", default=str(config.DB_FILE))
    parser.add_argument("--headless", action="store_true", help="scan without a VirtualBox window")
    parser.add_argument("--no-vm", action="store_true", help="do not control VirtualBox (simulator tests)")
    args = parser.parse_args()
    config.DATA.mkdir(exist_ok=True)
    check_free(args.agent_host, args.agent_port, "agent API")
    check_free("127.0.0.1", args.dashboard_port, "dashboard")
    agent_app, dashboard_app, _, _ = build(
        args.db, args.dashboard_port, {"use_vm": not args.no_vm, "headless": args.headless})
    try:
        asyncio.run(serve(agent_app, dashboard_app, args.agent_host, args.agent_port,
                          args.dashboard_port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
