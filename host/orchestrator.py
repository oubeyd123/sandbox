"""Runs one analysis from start to finish.

  1. Copy the sample to host/data/samples and record its SHA-256.
  2. Reset the VM: power off, restore the clean snapshot, start it. Each step is logged with
     the snapshot's name and UUID, which is the proof that every analysis starts clean.
  3. Wait for the agent's hello; hand it the task (sample, time limit, test folder).
  4. Watch the events until the sample's whole process tree has ended, or the time limit.
  5. Power off and restore the snapshot again, so nothing of the sample survives.
  6. Write the report.
"""

import asyncio
import hashlib
import shutil
import time
from pathlib import Path

import config
import report
import rules
import vm as vm_module

GRACE_SECONDS = 4  # after the end, so the agent's last batch (sent every second) arrives
SILENT_SECONDS = 20  # without any event from the agent (it sends every second): killed or frozen
CATCH_UP_SECONDS = 60  # at the time limit, for events Windows recorded but the agent has not read yet
START_SECONDS = 600  # from the agent's hello to the sample's start; long, because the VM can freeze for minutes


class AnalysisFailed(Exception):
    pass


class Orchestrator:
    def __init__(self, db, live, use_vm=True, headless=False, keep_vm=False, snapshot=config.SNAPSHOT,
                 vm=vm_module, say=print, fakenet=None):
        self.db, self.live, self.vm = db, live, vm
        self.fakenet = fakenet  # FakeInternet, or None: the VM then has no network at all
        self.use_vm, self.headless, self.keep_vm, self.snapshot = use_vm, headless, keep_vm, snapshot
        self.say = say
        self.stop_requested = False

    async def analyze(self, sample, timeout, test_folder, boot_timeout=600, as_admin=False, fake_net=True):
        """Run one analysis and return (analysis id, report paths)."""
        analysis_id = self.prepare(sample, timeout, test_folder, as_admin=as_admin, fake_net=fake_net)
        return analysis_id, await self.run(analysis_id, timeout, boot_timeout)

    def prepare(self, sample, timeout, test_folder, name=None, as_admin=False, fake_net=True):
        """Keep a copy of the sample and open its analysis. Returns the analysis id."""
        sample = Path(sample)
        name = name or sample.name
        content = sample.read_bytes()
        sha256 = hashlib.sha256(content).hexdigest()
        samples = config.DATA / "samples"
        samples.mkdir(parents=True, exist_ok=True)
        stored = samples / f"{sha256}.bin"
        if not stored.exists():
            shutil.copyfile(sample, stored)
        self.db.fail_unfinished("Interrupted: a new analysis started")
        # "preparing" until the VM is reset, so an agent of the old VM cannot take the task.
        analysis = self.db.create_analysis(name, sha256, len(content), timeout, test_folder, str(stored),
                                           status="preparing", as_admin=as_admin, fake_net=fake_net)
        analysis_id = analysis["id"]
        rights = "administrator" if as_admin else "normal user"
        self.say(f"Analysis {analysis_id}: {name}, SHA-256 {sha256}, runs as {rights}, "
                 f"fake internet {'on' if fake_net else 'off'}")
        self.db.log_step(analysis_id, "sample_received", file=name, sha256=sha256, size=len(content), rights=rights)
        return analysis_id

    async def run(self, analysis_id, timeout, boot_timeout=600):
        """Everything after prepare(). Returns the report paths."""
        self.stop_requested = False
        fake = self.fakenet if self.fakenet and self.db.get_analysis(analysis_id).get("fake_net", 1) else None
        try:
            if fake:
                problems = await asyncio.to_thread(fake.start, analysis_id)
                self.db.log_step(analysis_id, "fake_internet_started", address=fake.host,
                                 problems="; ".join(problems) or None)
                if problems:
                    self.say("Fake internet: some ports could not be used: " + "; ".join(problems))
            else:
                self.db.log_step(analysis_id, "fake_internet_off")
            await self._reset(analysis_id, "before")
            await self._wait_for_agent(analysis_id, boot_timeout)
            end_reason, detail = await self._watch(analysis_id, timeout)
            self.db.finish(analysis_id, "ended", end_reason, detail)
            self.say(f"Analysis {analysis_id}: {describe_end(end_reason, detail)}")
        except AnalysisFailed as error:
            self.db.log_step(analysis_id, "failed", error=str(error))
            self.db.finish(analysis_id, "failed", "failed", None, str(error))
            self.say(f"Analysis {analysis_id} failed: {error}")
        finally:
            if fake:
                self.db.log_step(analysis_id, "fake_internet_stopped", **await asyncio.to_thread(fake.stop))
            self.live.publish(analysis_id, {"type": "analysis", "analysis": self.db.get_analysis(analysis_id)})
            if not self.keep_vm:
                try:
                    await self._reset(analysis_id, "after")
                except AnalysisFailed as error:
                    self.db.log_step(analysis_id, "reset_after_failed", error=str(error))
        engine = rules.engine_for(self.db, analysis_id)
        verdict = report.final_verdict(engine, self.db.get_analysis(analysis_id))
        self.db.set_verdict(analysis_id, verdict)
        paths = await asyncio.to_thread(report.write, self.db, analysis_id)
        self.say(f"Verdict: {verdict}. Report: {paths['markdown']}")
        return paths

    def _check_stop(self):
        if self.stop_requested:
            raise AnalysisFailed("Stopped from the dashboard before the end")

    async def _reset(self, analysis_id, when):
        """Restore the clean snapshot and, before an analysis, start the VM."""
        if not self.use_vm:
            self.db.log_step(analysis_id, f"vm_{when}_skipped", reason="--no-vm: no VirtualBox control")
            if when == "before":
                self.db.set_waiting(analysis_id)
            return
        try:
            self.db.log_step(analysis_id, f"vm_{when}_state", **await asyncio.to_thread(self.vm.details))
            started = time.monotonic()
            await asyncio.to_thread(self.vm.restore, self.snapshot)
            facts = await asyncio.to_thread(self.vm.details)
            self.db.log_step(analysis_id, f"snapshot_restored_{when}", snapshot=self.snapshot,
                             seconds=round(time.monotonic() - started, 1), **facts)
            if facts.get("current_snapshot") != self.snapshot:
                raise AnalysisFailed(f"After the restore the VM is on '{facts.get('current_snapshot')}'")
            if when == "before":
                self.db.set_waiting(analysis_id)
                await asyncio.to_thread(self.vm.start, self.headless)
                self.db.log_step(analysis_id, "vm_started", headless=self.headless)
                self.say("VM restored to the clean snapshot and started; waiting for the agent")
            else:
                self.say("VM restored to the clean snapshot again")
        except vm_module.VMError as error:
            raise AnalysisFailed(f"VM control failed: {error}") from None

    async def _wait_for_agent(self, analysis_id, boot_timeout):
        deadline = time.monotonic() + boot_timeout
        while self.db.get_analysis(analysis_id)["status"] == "waiting":
            self._check_stop()
            if time.monotonic() > deadline:
                raise AnalysisFailed(f"The agent did not connect within {boot_timeout} s of the VM start")
            await asyncio.sleep(1)
        self.say("Agent connected and has the task")

    async def _watch(self, analysis_id, timeout):
        """Feed events to a fresh engine until the sample's tree has ended or time runs out."""
        engine = rules.engine_for(self.db, analysis_id, replay=False)
        last_id, started, deadline = 0, None, time.monotonic() + START_SECONDS
        reason, elapsed, behind = None, None, False
        last_seen, silent, problems = time.monotonic(), False, []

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
            self._check_stop()
            read()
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
        if reason == "timeout":
            elapsed = round(time.monotonic() - started, 1)
            await asyncio.sleep(GRACE_SECONDS)
            read()
            limit = time.monotonic() + CATCH_UP_SECONDS
            while behind and time.monotonic() < limit:
                self._check_stop()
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
        self.db.log_step(analysis_id, "collection_ended", reason=reason, **detail)
        return reason, detail


def describe_end(reason, detail):
    if reason == "finished":
        return f"the sample's processes all ended after {detail['elapsed_s']} s, within the time limit"
    if reason == "timeout":
        names = ", ".join(f"{p['name']} (PID {p['pid']})" for p in detail["running_at_end"])
        return (f"time limit of {detail['time_limit_s']} s reached before the program ended; "
                f"still running: {names or '?'}")
    return reason or "?"
