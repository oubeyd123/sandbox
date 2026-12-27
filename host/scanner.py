"""Runs the scans started from the dashboard, one at a time.

There is one VM. A second scan waits in the queue, which is kept in the database, so closing
Fennec does not lose it.
"""

import asyncio
import logging

import vms
from orchestrator import AnalysisFailed
from vm import VMError

MAX_QUEUE = 200


class Busy(Exception):
    pass


class Blocked(Exception):
    """No scan may start; the text says why."""


class Scanner:
    def __init__(self, orchestrator, boot_timeout=600):
        self.orchestrator, self.boot_timeout = orchestrator, boot_timeout
        self.current = None  # id of the running analysis, until its report is written
        # A queue left by an earlier start waits for the user: nothing runs without them.
        self.paused = bool(orchestrator.db.queued())
        self._busy = False
        self._batch = None  # the VM module whose base was checked for the queued scans now running
        self._task = None  # kept, or Python may drop the running task

    @property
    def busy(self):
        return self._busy

    @property
    def blocked(self):
        return self.orchestrator.blocked

    async def start(self, path, name, timeout, test_folder, as_admin=False, fake_net=True, vm=None):
        """Register the sample, start its analysis in the background and return its id.

        vm: the module of the hypervisor to use, or None for the current one.
        """
        if self._busy:
            raise Busy
        if self.blocked:
            raise Blocked(self.blocked)
        self._busy = True  # before the first await, so two uploads cannot both pass
        if vm:
            self.orchestrator.vm = vm
        try:
            self.current = await asyncio.to_thread(self.orchestrator.prepare, path, timeout, test_folder, name, as_admin, fake_net)
        except BaseException:
            self._busy = False
            raise
        self._task = asyncio.create_task(self._run(self.current, timeout))
        return self.current

    async def add(self, path, name, timeout, test_folder, as_admin=False, fake_net=True, vm=None):
        """Put the sample at the end of the queue and return its analysis id."""
        if len(self.orchestrator.db.queued()) >= MAX_QUEUE:
            raise Busy
        analysis_id = await asyncio.to_thread(self.orchestrator.prepare, path, timeout, test_folder, name,
                                              as_admin, fake_net, True, vm)
        self._next()
        return analysis_id

    def resume(self):
        self.paused = False
        self._next()

    def _next(self):
        """Start the oldest queued analysis if nothing is in the way. Runs on the event loop only."""
        if self._busy or self.paused or self.blocked:
            return
        waiting = self.orchestrator.db.queued()
        if not waiting:
            return
        row = waiting[0]
        self._busy, self.current = True, row["id"]
        self.orchestrator.vm = vms.ALL.get(row["vm"], self.orchestrator.vm)
        self.orchestrator.begin(row["id"])
        self._task = asyncio.create_task(self._run(row["id"], row["timeout_s"], queued=True))

    async def _verify_base(self, analysis_id):
        """Hash the whole base disk, before the first and after the last scan of a queue. KVM only."""
        machine = self.orchestrator.vm
        try:
            digest = await asyncio.to_thread(machine.verify_base)
            self.orchestrator.db.log_step(analysis_id, "base_verified", sha256=digest)
        except VMError as error:
            self.orchestrator.db.log_step(analysis_id, "base_check_failed", error=str(error))
            self.orchestrator.blocked = str(error)

    async def _run(self, analysis_id, timeout, queued=False):
        try:
            checks = queued and self.orchestrator.use_vm and hasattr(self.orchestrator.vm, "verify_base")
            if checks and self._batch is not self.orchestrator.vm:
                self._batch = self.orchestrator.vm
                await self._verify_base(analysis_id)
            await self.orchestrator.run(analysis_id, timeout, self.boot_timeout)
        except Exception as error:
            logging.exception("Analysis %s stopped on an unexpected error", analysis_id)
            db = self.orchestrator.db
            db.finish(analysis_id, "failed", "host_error", None, f"Unexpected error: {error}")
            if db.get_analysis(analysis_id)["verdict"] in (None, "clean"):
                db.set_verdict(analysis_id, "inconclusive")
        finally:
            try:
                if self._batch and (self.paused or not self.orchestrator.db.queued()):
                    if self._batch is self.orchestrator.vm:
                        await self._verify_base(analysis_id)
                    self._batch = None
            finally:
                self.current, self._busy = None, False
        self._next()

    def stop(self, analysis_id):
        """Ask the running analysis to end early, or take a waiting one out of the queue.

        Returns False if it is neither.
        """
        if self._busy and self.current == analysis_id:
            self.orchestrator.request_stop()
            return True
        db = self.orchestrator.db
        if any(row["id"] == analysis_id for row in db.queued()):
            db.finish(analysis_id, "failed", "stopped", None, "Taken out of the queue before it ran")
            db.set_verdict(analysis_id, "inconclusive")
            return True
        return False

    async def force_off(self, analysis_id):
        """Cut the VM's power now. The queue then waits too. Returns False if this scan is not running."""
        if not self._busy or self.current != analysis_id:
            return False
        self.paused = bool(self.orchestrator.db.queued())
        await asyncio.to_thread(self.orchestrator.force_off)
        return True

    async def recheck(self):
        """Try the reset again after it failed. Returns why scans are still blocked, or None."""
        if self._busy:
            raise Busy
        self._busy = True
        try:
            await asyncio.to_thread(self.orchestrator.recheck)
        except AnalysisFailed:
            pass  # self.blocked says why
        finally:
            self._busy = False
        self._next()
        return self.blocked
