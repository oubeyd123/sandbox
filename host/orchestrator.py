"""Runs one analysis from start to finish.

  1. Copy the sample to host/data/samples and record its SHA-256.
  2. Reset the VM: power off, restore the clean snapshot, start it. Each step is logged with
     the snapshot's name and UUID, which is the proof that every analysis starts clean.
  3. Wait for the agent's hello; hand it the task (sample, time limit, test folder).
  4. Watch the events until the sample's whole process tree has ended, or the time limit.
  5. Power off and restore the snapshot again, so nothing of the sample survives.
  6. Write the report.

A run can also end early: the user stops it, the limit for the whole run passes, the VM switches
itself off or the PC sleeps. Each has its own end reason, and none of them can be called clean.

A KVM VM has no network: the task goes in on a disc made in step 2, and receiver.py reads the
events from its serial port. It listens before the VM starts and stops after the power is cut.
"""

import asyncio
import hashlib
import shutil
import threading
import time
from pathlib import Path

import config
import event_schema
import power
import receiver as receiver_module
import report
import rules
import vm as vm_module
import vms

GRACE_SECONDS = 4  # after the end, so the agent's last batch (sent every second) arrives
SILENT_SECONDS = 20  # without any event from the agent (it sends every second): killed or frozen
CATCH_UP_SECONDS = 60  # at the time limit, for events Windows recorded but the agent has not read yet
START_SECONDS = 600  # from the agent's hello to the sample's start; long, because the VM can freeze for minutes
STOP_SECONDS = 5  # after "Stop and report", for events already on their way
VM_CHECK_SECONDS = 3  # how often to look if the VM is still on


class AnalysisFailed(Exception):
    """The run cannot go on. reason: the end reason to record."""

    def __init__(self, text, reason="failed"):
        super().__init__(text)
        self.reason = reason


class Orchestrator:
    def __init__(self, db, live, use_vm=True, headless=False, keep_vm=False, snapshot=config.SNAPSHOT,
                 vm=vm_module, say=print, fakenet=None, store=None, agent_api=True, serial=False):
        self.db, self.live, self.vm = db, live, vm
        self.fakenet = fakenet  # FakeInternet, or None: the VM then has no network at all
        self.use_vm, self.headless, self.keep_vm, self.snapshot = use_vm, headless, keep_vm, snapshot
        self.say = say
        self.store = store or event_schema.event_store(db, live, rules.Detector(db))
        self.agent_api = agent_api  # is the HTTP API for agents with a network running?
        self.serial = serial  # without a VM: listen on a socket for the simulator
        self.test_outside = False  # analyze.py only: the agent starts an unrelated process first (test T3)
        self.receiver = None
        self.stop_requested = self.forced = False
        self.limit_reached = self.vm_gone = False
        self.blocked = None  # why no analysis may start: the VM could not be reset
        self.guard = power.SleepGuard()
        self._vm_checked = 0.0

    @property
    def run_limit(self):
        """Seconds from the VM's start until it is switched off whatever happens, or None."""
        return getattr(self.vm, "RUN_LIMIT", None) if self.use_vm else None

    @property
    def clean_name(self):
        """The snapshot, or for KVM the base disk, that every run must start from."""
        return getattr(self.vm, "SNAPSHOT", None) or self.snapshot

    def by_serial(self, vm=None):
        return vms.by_serial(vm or self.vm) if self.use_vm else self.serial

    async def analyze(self, sample, timeout, test_folder, boot_timeout=600, as_admin=False, fake_net=True):
        """Run one analysis and return (analysis id, report paths)."""
        analysis_id = self.prepare(sample, timeout, test_folder, as_admin=as_admin, fake_net=fake_net)
        return analysis_id, await self.run(analysis_id, timeout, boot_timeout)

    def prepare(self, sample, timeout, test_folder, name=None, as_admin=False, fake_net=True,
                queued=False, vm=None):
        """Keep a copy of the sample and open its analysis. Returns the analysis id.

        queued: it waits for its turn; begin() makes it the running one.
        """
        sample = Path(sample)
        name = name or sample.name
        content = sample.read_bytes()
        sha256 = hashlib.sha256(content).hexdigest()
        samples = config.DATA / "samples"
        samples.mkdir(parents=True, exist_ok=True)
        stored = samples / f"{sha256}.bin"
        if not stored.exists():
            shutil.copyfile(sample, stored)
        if not queued:
            self._clear()
        # "preparing" until the VM is reset, so an agent of the old VM cannot take the task.
        no_network = self.by_serial(vm)
        fake_net = fake_net and not no_network
        analysis = self.db.create_analysis(name, sha256, len(content), timeout, test_folder, str(stored),
                                           status="queued" if queued else "preparing", as_admin=as_admin,
                                           fake_net=fake_net, vm=vms.name_of(vm or self.vm) if self.use_vm else None)
        analysis_id = analysis["id"]
        rights = "administrator" if as_admin else "normal user"
        self.say(f"Analysis {analysis_id}: {name}, SHA-256 {sha256}, runs as {rights}, "
                 + ("no network" if no_network else f"fake internet {'on' if fake_net else 'off'}"))
        self.db.log_step(analysis_id, "sample_received", file=name, sha256=sha256, size=len(content), rights=rights)
        return analysis_id

    def _clear(self):
        """Forget the last run. Here and not in run(), so a stop pressed in between is not lost."""
        self.db.fail_unfinished("Interrupted: a new analysis started")
        self.stop_requested = self.forced = self.limit_reached = self.vm_gone = False

    def begin(self, analysis_id):
        """Take a queued analysis out of the queue; run() comes next."""
        self._clear()
        self.db.set_status(analysis_id, "preparing")

    def request_stop(self):
        """Stop and report: end the observation now and keep what was seen."""
        self.stop_requested = True

    def force_off(self):
        """Cut the VM's power at once. Blocks until it is off; raises VMError if it stays on."""
        self.forced = self.stop_requested = True
        if self.use_vm:
            self._cut_power()

    def _cut_power(self):
        if self.receiver:
            self.receiver.expect_end()
        self.vm.power_off()

    def recheck(self):
        """Try the failed reset again; raises AnalysisFailed if the VM is still not clean."""
        try:
            self.vm.restore(self.clean_name)
            current = self.vm.details().get("current_snapshot")
        except vm_module.VMError as error:
            self.blocked = f"The VM could not be reset: {error}"
            raise AnalysisFailed(self.blocked) from None
        if current != self.clean_name:
            self.blocked = f"After the restore the VM is on '{current}'"
            raise AnalysisFailed(self.blocked)
        self.blocked = None

    def _limit_passed(self, analysis_id):
        """Runs in the timer's own thread, so nothing that hangs in the VM or here can delay it."""
        self.limit_reached = True
        try:
            self._cut_power()
            self.db.log_step(analysis_id, "run_limit_power_off", limit_s=self.run_limit)
        except vm_module.VMError as error:
            self.db.log_step(analysis_id, "run_limit_power_off_failed", error=str(error))

    async def _check_ready(self):
        """Refuse to run on a VM that is not isolated, before anything is touched."""
        if self.blocked:
            raise AnalysisFailed(f"Not started: {self.blocked}")
        if self.use_vm and not self.agent_api and not self.by_serial():
            raise AnalysisFailed(f"Not started: {vms.NEEDS_AGENT_API}")
        if not self.use_vm or not hasattr(self.vm, "readiness"):
            return
        try:
            result = await asyncio.to_thread(self.vm.readiness, self.clean_name)
        except vm_module.VMError as error:
            raise AnalysisFailed(f"Not started: the VM could not be checked: {error}") from None
        if not result["ready"]:
            raise AnalysisFailed("Not started: " + " ".join(result["problems"]))

    async def run(self, analysis_id, timeout, boot_timeout=600):
        """Everything after prepare(). Returns the report paths."""
        limit, touched = None, False
        serial = self.by_serial()
        fake = self.fakenet if self.fakenet and not serial and self.db.get_analysis(analysis_id).get("fake_net", 1) else None
        try:
            await self._check_ready()
            if self.use_vm:
                problem = await asyncio.to_thread(self.guard.start)
                self.db.log_step(analysis_id, "sleep_blocked", problem=problem)
            if fake:
                problems = await asyncio.to_thread(fake.start, analysis_id)
                self.db.log_step(analysis_id, "fake_internet_started", address=fake.host,
                                 problems="; ".join(problems) or None)
                if problems:
                    self.say("Fake internet: some ports could not be used: " + "; ".join(problems))
            elif not serial:
                self.db.log_step(analysis_id, "fake_internet_off")
            touched = True
            if self.run_limit:
                limit = threading.Timer(self.run_limit, self._limit_passed, (analysis_id,))
                limit.daemon = True
            await self._reset(analysis_id, "before", limit)
            await self._wait_for_agent(analysis_id, boot_timeout)
            end_reason, detail = await self._watch(analysis_id, timeout)
            await self._close_receiver(analysis_id, end_reason, detail)
            self.db.finish(analysis_id, "ended", end_reason, detail)
            self.say(f"Analysis {analysis_id}: {describe_end(end_reason, detail)}")
        except AnalysisFailed as error:
            self.db.log_step(analysis_id, "failed", error=str(error))
            self.db.finish(analysis_id, "failed", error.reason, None, str(error))
            self.say(f"Analysis {analysis_id} failed: {error}")
        finally:
            await self._close_receiver(analysis_id)
            if fake:
                self.db.log_step(analysis_id, "fake_internet_stopped", **await asyncio.to_thread(fake.stop))
            self.live.publish(analysis_id, {"type": "analysis", "analysis": self.db.get_analysis(analysis_id)})
            if touched and not self.keep_vm:
                try:
                    await self._reset(analysis_id, "after")
                except AnalysisFailed as error:
                    self.db.log_step(analysis_id, "reset_after_failed", error=str(error))
                    self.blocked = f"The VM could not be reset after analysis {analysis_id}: {error}"
            if limit:
                limit.cancel()
            await asyncio.to_thread(self.guard.stop)
        engine = rules.engine_for(self.db, analysis_id)
        rules.save_detections(self.db, analysis_id, engine)  # without what came after a stop
        verdict = report.final_verdict(engine, self.db.get_analysis(analysis_id))
        self.db.set_verdict(analysis_id, verdict)
        paths = await asyncio.to_thread(report.write, self.db, analysis_id)
        self.say(f"Verdict: {verdict}. Report: {paths['markdown']}")
        return paths

    async def _close_receiver(self, analysis_id, reason=None, detail=None):
        """Cut the power, take in what the VM had already sent, and record how complete it was."""
        receiver = self.receiver
        if not receiver:
            return
        receiver.expect_end()
        if self.use_vm and not self.keep_vm:
            try:
                await asyncio.to_thread(self.vm.power_off)
            except vm_module.VMError as error:  # the reset that follows fails too, and blocks the next run
                self.db.log_step(analysis_id, "power_off_failed", error=str(error))
        numbers = await asyncio.to_thread(receiver.stop)
        self.receiver = None
        self.db.log_step(analysis_id, "events_received", **numbers)
        if detail is None:
            return
        if numbers["error"]:
            detail["monitoring_problems"].append("this PC could not store everything the VM sent")
        if reason == "finished":
            # What arrived during the power cut may show a process that nobody watched to its end.
            running = rules.engine_for(self.db, analysis_id).run_status()["running"]
            if running:
                detail["running_at_end"] = [{"pid": p["pid"], "name": p["name"], "start_event": p["start_id"]}
                                            for p in running]
                detail["monitoring_problems"].append(
                    "a process of the sample started just before the VM was switched off, and what it did was not seen")

    async def _listen(self, analysis_id):
        """Before the VM starts: make its disks and listen for its serial port."""
        analysis = {**self.db.get_analysis(analysis_id), "test_outside": self.test_outside}
        try:
            if self.use_vm:
                path = await asyncio.to_thread(self.vm.prepare_run, analysis)
                self.db.log_step(analysis_id, "run_prepared", test_outside=self.test_outside)
            else:
                path = receiver_module.socket_folder(analysis_id)
            receiver = receiver_module.Receiver(self.db, self.live, self.store, analysis_id, path)
            receiver.listen()
        except OSError as error:
            raise AnalysisFailed(f"The serial port's socket could not be made: {error}") from None
        self.receiver = receiver
        self.say(f"Listening for the agent on {path}")

    async def _interruption(self):
        """Why the run must end now, as (end reason, sentence), or None."""
        if not self.stop_requested and not self.limit_reached and not self.vm_gone \
                and self.use_vm and hasattr(self.vm, "is_off") \
                and time.monotonic() - self._vm_checked > VM_CHECK_SECONDS:
            self._vm_checked = time.monotonic()
            try:
                self.vm_gone = await asyncio.to_thread(self.vm.is_off)
            except vm_module.VMError:
                pass  # no answer is not "off"; the limit for the whole run still applies
        # The user and the limit come first: both switch the VM off themselves.
        if self.stop_requested:
            return "stopped", "Stopped by the user"
        if self.limit_reached:
            return "run_limit", f"The limit of {self.run_limit} s for the whole run passed"
        if self.use_vm and self.guard.slept():
            return "host_error", f"This PC slept for {self.guard.slept()} s"
        if self.vm_gone:
            return "vm_stopped", "The VM switched off or crashed"
        return None

    async def _check_stop(self):
        """Before the sample runs, any interruption ends the analysis without a result."""
        found = await self._interruption()
        if found:
            raise AnalysisFailed(f"{found[1]} before the program started", found[0])

    async def _reset(self, analysis_id, when, limit=None):
        """Restore the clean snapshot and, before an analysis, start the VM and the run's limit."""
        if not self.use_vm:
            self.db.log_step(analysis_id, f"vm_{when}_skipped", reason="--no-vm: no VM control")
            if when == "before":
                if self.by_serial():
                    await self._listen(analysis_id)
                self.db.set_waiting(analysis_id)
            return
        try:
            self.db.log_step(analysis_id, f"vm_{when}_state", **await asyncio.to_thread(self.vm.details))
            started = time.monotonic()
            await asyncio.to_thread(self.vm.restore, self.clean_name)
            facts = await asyncio.to_thread(self.vm.details)
            self.db.log_step(analysis_id, f"snapshot_restored_{when}", snapshot=self.clean_name,
                             seconds=round(time.monotonic() - started, 1), **facts)
            if facts.get("current_snapshot") != self.clean_name:
                raise AnalysisFailed(f"After the restore the VM is on '{facts.get('current_snapshot')}'")
            if when == "before":
                if self.by_serial():
                    await self._listen(analysis_id)
                await self._check_stop_requested()
                self.db.set_waiting(analysis_id)
                if limit:
                    limit.start()
                self._vm_checked = time.monotonic()
                await asyncio.to_thread(self.vm.start, self.headless)
                self.db.log_step(analysis_id, "vm_started", headless=self.headless)
                self.say("VM restored to the clean snapshot and started; waiting for the agent")
            else:
                self.say("VM restored to the clean snapshot again")
        except vm_module.VMError as error:
            if when == "before":
                await self._check_stop_requested()  # the power was cut while the VM was starting
            raise AnalysisFailed(f"VM control failed: {error}") from None

    async def _check_stop_requested(self):
        if self.stop_requested or self.limit_reached:
            await self._check_stop()

    async def _wait_for_agent(self, analysis_id, boot_timeout):
        if self.use_vm:
            boot_timeout = min(boot_timeout, getattr(self.vm, "AGENT_WAIT", boot_timeout))
        deadline = time.monotonic() + boot_timeout
        while self.db.get_analysis(analysis_id)["status"] == "waiting":
            await self._check_stop()
            if time.monotonic() > deadline:
                raise AnalysisFailed(f"The agent did not connect within {boot_timeout} s of the VM start"
                                     + (self._what_came() if self.receiver else ""))
            await asyncio.sleep(1)
        self.say("Agent connected and has the task")

    def _what_came(self):
        """How far the serial link got, to tell a VM that hangs from an agent that is wrong."""
        if self.receiver.protocol.refused:
            return f": its hello was for another run ({self.receiver.protocol.refused})"
        if self.receiver.received:
            return ": something arrived on the serial port, but no valid hello"
        return ": nothing arrived on the serial port (Windows did not reach the desktop, or its agent did not start)"

    async def _watch(self, analysis_id, timeout):
        """Feed events to a fresh engine until the sample's tree has ended or time runs out."""
        engine = rules.engine_for(self.db, analysis_id, replay=False)
        last_id, started, deadline = 0, None, time.monotonic() + START_SECONDS
        reason, elapsed, behind = None, None, False
        last_seen, silent, problems, found = time.monotonic(), False, [], None

        def read():
            nonlocal last_id, behind, last_seen, silent
            events = self.db.get_events(analysis_id, last_id)
            if not events and started is not None and not silent \
                    and time.monotonic() - last_seen > SILENT_SECONDS:
                silent = True
                moment = f"{round(time.monotonic() - started)} s after the sample started"
                problems.append(f"the agent in the VM stopped reporting {moment} (killed, or the VM froze)")
                self.db.log_step(analysis_id, "agent_silent", after_s=round(time.monotonic() - started))
            if events:
                last_seen, silent = time.monotonic(), False
                last_id = events[-1]["id"]
                engine.feed(events)
                for event in events:
                    if event["kind"] == "metrics":
                        behind = bool(event["data"].get("behind"))

        while True:
            found = await self._interruption()
            if found and started is None:
                raise AnalysisFailed(f"{found[1]} before the program started", found[0])
            read()
            if found:
                reason = found[0]
                elapsed = round(time.monotonic() - started, 1)
                break
            status = engine.run_status()
            if status["state"] == "failed":
                raise AnalysisFailed("The agent could not start the sample: "
                                     + engine.errors[0]["data"].get("error", "?"))
            if started is None and engine.sample_event:
                started = time.monotonic()
                deadline = started + timeout
                self.db.log_step(analysis_id, "sample_started", pid=engine.sample_pid,
                                 time_limit_s=timeout, event_id=engine.sample_event["id"])
                self.say(f"Sample running as PID {engine.sample_pid}; time limit {timeout} s")
            if started is not None and status["state"] == "finished" and not behind:
                # The last events may still be on their way, for example a child process that
                # started just before its parent ended. Then the tree is running after all.
                elapsed = round(time.monotonic() - started, 1)
                await asyncio.sleep(GRACE_SECONDS)
                read()
                if engine.run_status()["state"] == "finished" and not behind:
                    reason = "finished"
            elif time.monotonic() > deadline:
                if started is None:
                    raise AnalysisFailed(f"The sample did not start within {START_SECONDS} s of the hello")
                reason = "timeout"
            if reason:
                break
            await asyncio.sleep(1)
        cutoff = None
        if reason == "stopped":
            cutoff = last_id  # what comes later is kept and marked, but not counted
            if not self.forced:
                await asyncio.sleep(STOP_SECONDS)
        if reason == "timeout":
            elapsed = round(time.monotonic() - started, 1)
            await asyncio.sleep(GRACE_SECONDS)
            read()
            limit = time.monotonic() + CATCH_UP_SECONDS
            while behind and time.monotonic() < limit:
                if await self._interruption():
                    break
                await asyncio.sleep(1)
                read()
        status = engine.run_status()
        if reason == "timeout" and status["state"] == "finished" and not behind:
            reason = "finished"  # it ended in the grace period
        running = [{"pid": p["pid"], "name": p["name"], "start_event": p["start_id"]} for p in status["running"]]
        exit_codes = {e["pid"]: e["data"].get("exit_code") for e in engine.exits}
        detail = {"elapsed_s": elapsed, "time_limit_s": timeout, "running_at_end": running,
                  "root_exit_code": exit_codes.get(engine.sample_pid), "events_missing": behind,
                  "monitoring_problems": problems}
        if cutoff is not None:
            detail |= {"stopped_after_event": cutoff, "forced_off": self.forced}
        if reason == "run_limit":
            detail["run_limit_s"] = self.run_limit
        if reason == "host_error":
            detail["cause"] = found[1]
        self.db.log_step(analysis_id, "collection_ended", reason=reason, **detail)
        return reason, detail


def describe_end(reason, detail):
    if reason == "finished":
        return f"the sample's processes all ended after {detail['elapsed_s']} s, within the time limit"
    if reason == "timeout":
        names = ", ".join(f"{p['name']} (PID {p['pid']})" for p in detail["running_at_end"])
        return (f"time limit of {detail['time_limit_s']} s reached before the program ended; "
                f"still running: {names or '?'}")
    if reason == "stopped":
        return f"stopped by the user after {detail['elapsed_s']} s"
    if reason == "run_limit":
        return f"the VM was switched off: the limit of {detail['run_limit_s']} s for the whole run passed"
    if reason == "vm_stopped":
        return f"the VM switched off or crashed {detail['elapsed_s']} s after the program started"
    if reason == "host_error":
        return detail["cause"]
    return reason or "?"
