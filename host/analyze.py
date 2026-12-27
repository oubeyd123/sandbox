"""The control tool: analyzes one .exe from start to finish and writes its report.

    .venv\\Scripts\\python analyze.py C:\\samples\\unknown.exe
    .venv\\Scripts\\python analyze.py unknown.exe --timeout 60 --test-folder C:\\TestData

It resets the VM to the clean snapshot, runs the sample with a time limit, collects the
events, resets the VM again and writes host\\data\\reports\\<id>\\report.md and report.json.
The live dashboard runs meanwhile on http://127.0.0.1:8001. Do not run main.py at the same time.

--no-vm skips the VM and waits for any agent, for a test with simulate_vm.py. With --serial it
listens on a Unix socket, as for a KVM VM, and prints its path for simulate_vm.py --socket.
--verify-base reads the whole KVM base disk and checks its hash, before and after the scan; without
a sample it does only that.
"""

import argparse
import asyncio
import re
import sys
from pathlib import Path

import config
import main
import vms
from orchestrator import Orchestrator
from vm import VMError

SAFE_FOLDER = re.compile(r"^[A-Za-z]:\\[A-Za-z0-9 _.\\-]*$")


async def run(args, agent_app, dashboard_app, db, live):
    servers = main.servers(agent_app, dashboard_app, args.agent_host, args.agent_port, args.dashboard_port)
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    print(f"Live view: http://127.0.0.1:{args.dashboard_port}", flush=True)
    orchestrator = Orchestrator(db, live, use_vm=not args.no_vm, vm=vms.ALL[args.vm], headless=args.headless,
                                keep_vm=args.keep_vm, snapshot=args.snapshot,
                                say=lambda text: print(text, flush=True), agent_api=bool(agent_app),
                                fakenet=agent_app.state.fake_internet if agent_app else None, serial=args.serial)
    orchestrator.test_outside = args.test_outside_process
    try:
        await orchestrator.analyze(args.sample, args.timeout, args.test_folder, args.boot_timeout,
                                   as_admin=args.admin, fake_net=not args.no_fake_internet)
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)


def check_base():
    print("Checking the whole base disk; this can take a minute", flush=True)
    try:
        print(f"Base disk unchanged, SHA-256 {vms.ALL['kvm'].verify_base()}", flush=True)
    except VMError as error:
        sys.exit(f"STOP: {error}")


def main_cli():
    parser = argparse.ArgumentParser(description="Analyze one Windows executable in the sandbox VM")
    parser.add_argument("sample", type=Path, nargs="?", help="the .exe to analyze")
    parser.add_argument("--timeout", type=int, default=config.TIME_LIMIT,
                        help=f"seconds the sample may run (default {config.TIME_LIMIT})")
    parser.add_argument("--test-folder", default=config.TEST_FOLDER,
                        help=f"folder in the VM to watch (default {config.TEST_FOLDER})")
    parser.add_argument("--boot-timeout", type=int, default=600, help="seconds to wait for the agent (KVM: at most 240)")
    parser.add_argument("--snapshot", default=config.SNAPSHOT, help="VirtualBox only")
    parser.add_argument("--vm", choices=list(vms.ALL), default=vms.default(),
                        help="hypervisor to use (default here: %(default)s)")
    parser.add_argument("--headless", action="store_true", help="no VM window")
    parser.add_argument("--keep-vm", action="store_true", help="leave the VM running afterwards, to look at it")
    parser.add_argument("--no-vm", action="store_true", help="do not control any VM (simulator tests)")
    parser.add_argument("--serial", action="store_true", help="with --no-vm: listen on a socket like for KVM")
    parser.add_argument("--verify-base", action="store_true", help="check the hash of the whole KVM base disk")
    parser.add_argument("--test-outside-process", action="store_true",
                        help="acceptance test T3 on KVM: the agent also starts an unrelated process that renames files")
    parser.add_argument("--admin", action="store_true", help="run the sample as administrator")
    parser.add_argument("--no-fake-internet", action="store_true", help="give the VM no network at all")
    parser.add_argument("--agent-host", default=config.AGENT_API_HOST)
    parser.add_argument("--agent-port", type=int, default=config.AGENT_API_PORT)
    parser.add_argument("--dashboard-port", type=int, default=config.DASHBOARD_PORT)
    parser.add_argument("--db", default=str(config.DB_FILE))
    args = parser.parse_args()
    if args.serial and not args.no_vm:
        sys.exit("--serial is only for --no-vm; a KVM scan always uses the serial port")
    by_serial = args.serial if args.no_vm else vms.by_serial(vms.ALL[args.vm])
    if args.test_outside_process and (args.no_vm or not by_serial):
        sys.exit("--test-outside-process needs a KVM scan")
    if args.verify_base:
        check_base()
        if not args.sample:
            return
    if not args.sample:
        parser.error("which .exe should be analyzed?")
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
    if not by_serial:
        main.check_free(args.agent_host, args.agent_port, "agent API")
    main.check_free("127.0.0.1", args.dashboard_port, "dashboard")
    agent_app, dashboard_app, db, live = main.build(args.db, args.dashboard_port, agent_host=args.agent_host,
                                                   network=not by_serial)
    try:
        asyncio.run(run(args, agent_app, dashboard_app, db, live))
    except KeyboardInterrupt:
        print("Stopped. The VM may still be running; the next analysis resets it.")
        return
    if args.verify_base:
        check_base()


if __name__ == "__main__":
    main_cli()
