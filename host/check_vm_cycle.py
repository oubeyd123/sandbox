"""Phase 2 check: restore, start and power off the VM five times in a row.

Everything done in the VM since the snapshot is lost.

    python check_vm_cycle.py                 uses the snapshot from config.py
    python check_vm_cycle.py "My snapshot"   uses another one
"""

import sys
import time

import config
import vm

CYCLES = 5
SECONDS_RUNNING = 10


def main():
    snapshot = sys.argv[1] if len(sys.argv) > 1 else config.SNAPSHOT
    try:
        current = vm.state()
        if current not in vm.OFF_STATES:
            sys.exit(f"The VM is '{current}'. Shut it down first, then run this again.")
        for cycle in range(1, CYCLES + 1):
            began = time.monotonic()
            vm.restore(snapshot)
            vm.start()
            time.sleep(SECONDS_RUNNING)
            vm.power_off()
            print(f"Cycle {cycle}/{CYCLES} OK ({time.monotonic() - began:.0f} s)", flush=True)
        vm.restore(snapshot)
    except vm.VMError as error:
        sys.exit(f"FAILED: {error}")
    print("PASSED: the VM is off and back at the snapshot.")


if __name__ == "__main__":
    main()
