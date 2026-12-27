"""The control tool: analyzes one .exe from start to finish and writes its report.

    .venv\\Scripts\\python analyze.py C:\\samples\\unknown.exe
    .venv\\Scripts\\python analyze.py unknown.exe --timeout 60 --test-folder C:\\TestData

It resets the VM to the clean snapshot, runs the sample with a time limit, collects the
events, resets the VM again and writes host\\data\\reports\\<id>\\report.md and report.json.
The live dashboard runs meanwhile on http://127.0.0.1:8001. Do not run main.py at the same time.

--no-vm skips the VM and waits for any agent, for a test with simulate_vm.py.
"""

import argparse
import asyncio
import re
import sys
from pathlib import Path

import uvicorn

import config
import main
import vms
from orchestrator import Orchestrator

SAFE_FOLDER = re.compile(r"^[A-Za-z]:\\[A-Za-z0-9 _.\\-]*$")


async def run(args, agent_app, dashboard_app, db, live):
    servers = [
        uvicorn.Server(uvicorn.Config(agent_app, host=args.agent_host, port=args.agent_port,
                                      log_level="warning", ws="none")),
        uvicorn.Server(uvicorn.Config(dashboard_app, host="127.0.0.1", port=args.dashboard_port,
                                      log_level="warning")),
    ]
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    print(f"Live view: http://127.0.0.1:{args.dashboard_port}", flush=True)
    orchestrator = Orchestrator(db, live, use_vm=not args.no_vm, vm=vms.ALL[args.vm], headless=args.headless,
                                keep_vm=args.keep_vm, snapshot=args.snapshot,
                                say=lambda text: print(text, flush=True), fakenet=agent_app.state.fake_internet)
    try:
        await orchestrator.analyze(args.sample, args.timeout, args.test_folder, args.boot_timeout,
                                   as_admin=args.admin, fake_net=not args.no_fake_internet)
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)


def main_cli():
    parser = argparse.ArgumentParser(description="Analyze one Windows executable in the sandbox VM")
    parser.add_argument("sample", type=Path, help="the .exe to analyze")
    parser.add_argument("--timeout", type=int, default=config.TIME_LIMIT,
                        help=f"seconds the sample may run (default {config.TIME_LIMIT})")
    parser.add_argument("--test-folder", default=config.TEST_FOLDER,
                        help=f"folder in the VM to watch (default {config.TEST_FOLDER})")
    parser.add_argument("--boot-timeout", type=int, default=600, help="seconds to wait for the agent")
    parser.add_argument("--snapshot", default=config.SNAPSHOT)
    parser.add_argument("--vm", choices=list(vms.ALL), default=vms.default(),
                        help="hypervisor to use (default here: %(default)s)")
    parser.add_argument("--headless", action="store_true", help="no VM window")
    parser.add_argument("--keep-vm", action="store_true", help="leave the VM running afterwards, to look at it")
    parser.add_argument("--no-vm", action="store_true", help="do not control any VM (simulator tests)")
    parser.add_argument("--admin", action="store_true", help="run the sample as administrator")
    parser.add_argument("--no-fake-internet", action="store_true", help="give the VM no network at all")
    parser.add_argument("--agent-host", default=config.AGENT_API_HOST)
    parser.add_argument("--agent-port", type=int, default=config.AGENT_API_PORT)
    parser.add_argument("--dashboard-port", type=int, default=config.DASHBOARD_PORT)
    parser.add_argument("--db", default=str(config.DB_FILE))
    args = parser.parse_args()
    if not args.sample.is_file():
        sys.exit(f"No such file: {args.sample}")
    if not 5 <= args.timeout <= 3600:
        sys.exit("--timeout must be between 5 and 3600 seconds")
    longest = 3600 if args.no_vm else vms.max_timeout(vms.ALL[args.vm])
    if args.timeout > longest:
        sys.exit(f"--timeout can be at most {longest} seconds with this virtual machine")
    if not SAFE_FOLDER.match(args.test_folder):
        sys.exit("--test-folder must be a plain path such as C:\\TestData")
    config.DATA.mkdir(exist_ok=True)
    main.check_free(args.agent_host, args.agent_port, "agent API")
    main.check_free("127.0.0.1", args.dashboard_port, "dashboard")
    agent_app, dashboard_app, db, live = main.build(args.db, args.dashboard_port, agent_host=args.agent_host)
    try:
        asyncio.run(run(args, agent_app, dashboard_app, db, live))
    except KeyboardInterrupt:
        print("Stopped. The VM may still be running; the next analysis resets it.")


if __name__ == "__main__":
    main_cli()
