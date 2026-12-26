"""Runs the scans started from the dashboard, one at a time.

There is one VM, so a second scan is refused while one is running.
"""

import asyncio
import logging


class Busy(Exception):
    pass


class Scanner:
    def __init__(self, orchestrator, boot_timeout=600):
        self.orchestrator, self.boot_timeout = orchestrator, boot_timeout
        self.current = None  # id of the running analysis, until its report is written
        self._busy = False
        self._task = None  # kept, or Python may drop the running task

    @property
    def busy(self):
        return self._busy

    async def start(self, path, name, timeout, test_folder, as_admin=False, fake_net=True, vm=None):
        """Register the sample, start its analysis in the background and return its id.

        vm: the module of the hypervisor to use, or None for the current one.
        """
        if self._busy:
            raise Busy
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

    async def _run(self, analysis_id, timeout):
        try:
            await self.orchestrator.run(analysis_id, timeout, self.boot_timeout)
        except Exception as error:
            logging.exception("Analysis %s stopped on an unexpected error", analysis_id)
            self.orchestrator.db.finish(analysis_id, "failed", "failed", None, f"Unexpected error: {error}")
        finally:
            self.current, self._busy = None, False

    def stop(self, analysis_id):
        """Ask the running analysis to end early. Returns False if it is not running."""
        if not self._busy or self.current != analysis_id:
            return False
        self.orchestrator.stop_requested = True
        return True
