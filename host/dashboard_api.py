"""The API and WebSocket the browser uses. Listens on 127.0.0.1 only."""

import asyncio
import json
import re
import uuid
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

import config
import manual
import report
import report_html
import threat
import rules
import vm as vm_module
import vms
from scanner import Blocked, Busy

DIST = Path(__file__).resolve().parent.parent / "dashboard" / "dist"


class DashboardFiles(StaticFiles):
    """Makes the browser check for a newer page, so an update is never hidden by its cache."""

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


MAX_SAMPLE = 200 * 1024 * 1024  # bytes
UNFINISHED = {"queued", "preparing", "waiting", "running"}


def create_app(db, live, scanner=None, port=config.DASHBOARD_PORT):
    """scanner=None: scans cannot be started from the browser (analyze.py runs its own)."""
    # Pages allowed to open the WebSocket and to start scans: the built dashboard and the Vite
    # dev server. Without this check, any website open in the browser could do both.
    origins = {f"http://{host}:{p}" for host in ("127.0.0.1", "localhost") for p in (port, 5173)}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def analysis_or_404(analysis_id):
        analysis = db.get_analysis(analysis_id)
        if not analysis:
            raise HTTPException(404)
        return analysis

    @app.get("/api/analyses")
    def analyses():
        return db.list_analyses()

    @app.get("/api/analyses/{analysis_id}")
    def analysis(analysis_id: int):
        return analysis_or_404(analysis_id)

    @app.get("/api/analyses/{analysis_id}/events")
    def events(analysis_id: int):
        analysis_or_404(analysis_id)
        return db.get_events(analysis_id)

    @app.get("/api/analyses/{analysis_id}/detections")
    def detections(analysis_id: int):
        analysis_or_404(analysis_id)
        return rules.detections_for(db, analysis_id)

    def own_page(request: Request):
        if request.headers.get("origin") not in origins:
            raise HTTPException(403)

    def built_report(analysis_id):
        analysis_or_404(analysis_id)
        return report.build(db, analysis_id)

    @app.get("/api/analyses/{analysis_id}/report")
    def full_report(analysis_id: int):
        return built_report(analysis_id)

    @app.get("/api/analyses/{analysis_id}/report.{kind}")
    def download(analysis_id: int, kind: str):
        if kind not in ("md", "json", "html"):
            raise HTTPException(404)
        built = built_report(analysis_id)
        text, media = {"md": lambda: (report.markdown(built), "text/markdown"),
                       "html": lambda: (report_html.page(built), "text/html"),
                       "json": lambda: (json.dumps(built, indent=1, ensure_ascii=False), "application/json")}[kind]()
        # Always a download: a page made from the VM's data never runs as part of this site.
        return Response(text, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="report-{analysis_id}.{kind}"'})

    @app.get("/api/analyses/{analysis_id}/progress")
    def progress(analysis_id: int):
        analysis = analysis_or_404(analysis_id)
        mine = bool(scanner and scanner.current == analysis_id)
        waiting = bool(scanner) and analysis["status"] == "queued"
        return {"analysis": analysis, "steps": db.get_steps(analysis_id), "can_stop": mine or waiting,
                "can_force_off": mine and scanner.orchestrator.use_vm,
                "done": not mine and analysis["status"] not in UNFINISHED}

    @app.get("/api/scans")
    def scans():
        rows = db.list_scans()
        for row in rows:
            done = row["status"] not in UNFINISHED
            row["threat"] = threat.rate(row["verdict"], [f["rule"] for f in row["findings"]]) if done else None
        return rows

    @app.get("/api/scanner")
    def scanner_state():
        return {"enabled": scanner is not None, "busy": bool(scanner and scanner.busy),
                "current": scanner.current if scanner else None, "default_timeout": config.TIME_LIMIT,
                "queue": [{"id": row["id"], "file_name": row["file_name"]} for row in db.queued()],
                "paused": bool(scanner and scanner.paused), "blocked": scanner.blocked if scanner else None}

    def has_agent_api():
        return not scanner or scanner.orchestrator.agent_api

    def hypervisor(name):
        """The module for a name from the browser; None keeps the current one."""
        if name is None:
            return None
        if name not in vms.ALL:
            raise HTTPException(400, "Unknown virtual machine type.")
        reason = vms.unavailable(vms.ALL[name], has_agent_api())
        if reason:
            raise HTTPException(409, f"{reason}.")
        return vms.ALL[name]

    @app.get("/api/vms")
    def vm_choices():
        current = vms.name_of(scanner.orchestrator.vm) if scanner else None
        return {"current": current, "choices": vms.choices(has_agent_api())}

    @app.get("/api/vm")
    def vm_state(vm: str | None = None):
        if not scanner or not scanner.orchestrator.use_vm:
            return {"ready": True, "state": None, "problems": []}
        if vm in vms.ALL and (reason := vms.unavailable(vms.ALL[vm], has_agent_api())):
            return {"ready": False, "state": None, "problems": [f"{reason}."]}
        try:
            return (hypervisor(vm) or scanner.orchestrator.vm).readiness(scanner.orchestrator.snapshot)
        except vm_module.VMError as error:
            return {"ready": False, "state": None, "problems": [str(error)]}

    @app.post("/api/scans", status_code=201, dependencies=[Depends(own_page)])
    async def start_scan(request: Request, name: Annotated[str, Query(max_length=255)],
                         timeout: Annotated[int, Query(ge=5, le=3600)] = config.TIME_LIMIT,
                         admin: bool = False, fake_internet: bool = True, vm: str | None = None,
                         queue: bool = False):
        """The body is the .exe itself. queue: wait for the scans before it instead of being refused."""
        if not scanner:
            raise HTTPException(409, "Scans can only be started here when main.py runs the sandbox.")
        name = re.sub(r"[^\w .()\[\]-]", "_", re.split(r"[\\/]", name)[-1]).strip()
        if not name.lower().endswith(".exe"):
            raise HTTPException(400, "Only .exe files can be analyzed.")
        if scanner.busy and not queue:
            raise HTTPException(409, "Another scan is running. Wait for it to end.")
        if scanner.blocked and not queue:
            raise HTTPException(409, f"Scans are blocked. {scanner.blocked}")
        chosen = hypervisor(vm)
        longest = vms.max_timeout(chosen or scanner.orchestrator.vm) if scanner.orchestrator.use_vm else 3600
        if timeout > longest:
            raise HTTPException(400, f"The time limit can be at most {longest} s with this virtual machine.")
        uploads = config.DATA / "uploads"
        uploads.mkdir(parents=True, exist_ok=True)
        path = uploads / f"{uuid.uuid4().hex}.bin"
        try:
            size = 0
            with path.open("wb") as file:
                async for chunk in request.stream():
                    if size == 0 and chunk and not chunk.startswith(b"MZ"[:len(chunk)]):
                        raise HTTPException(400, "This is not a Windows program, whatever its name says.")
                    size += len(chunk)
                    if size > MAX_SAMPLE:
                        raise HTTPException(413, "The file is larger than 200 MB.")
                    file.write(chunk)
            if size < 64:
                raise HTTPException(400, "The file is empty or not a Windows program.")
            submit = scanner.add if queue else scanner.start
            return {"id": await submit(path, name, timeout, config.TEST_FOLDER, admin, fake_internet, chosen)}
        except Busy:
            raise HTTPException(409, "The queue is full." if queue else
                                "Another scan is running. Wait for it to end.") from None
        except Blocked as reason:
            raise HTTPException(409, f"Scans are blocked. {reason}") from None
        finally:
            path.unlink(missing_ok=True)

    @app.post("/api/scans/manual", status_code=201, dependencies=[Depends(own_page)])
    async def start_manual():
        """A scan of our own menu: the user starts harmless samples from it in the VM's window."""
        if not scanner:
            raise HTTPException(409, "Scans can only be started here when main.py runs the sandbox.")
        if scanner.orchestrator.headless:
            raise HTTPException(409, "Fennec was started with --headless, so the VM has no window.")
        if manual.missing():
            raise HTTPException(409, manual.missing())
        chosen = hypervisor("kvm")
        try:
            return {"id": await scanner.start(manual.BUILT / manual.MENU, manual.MENU, vms.max_timeout(vms.ALL["kvm"]),
                                              config.TEST_FOLDER, False, False, chosen)}
        except Busy:
            raise HTTPException(409, "Another scan is running. Wait for it to end.") from None
        except Blocked as reason:
            raise HTTPException(409, f"Scans are blocked. {reason}") from None

    @app.post("/api/analyses/{analysis_id}/stop", status_code=204, dependencies=[Depends(own_page)])
    async def stop(analysis_id: int):
        if not scanner or not scanner.stop(analysis_id):
            raise HTTPException(409, "This scan is not running.")
        return Response(status_code=204)

    @app.post("/api/analyses/{analysis_id}/force-off", status_code=204, dependencies=[Depends(own_page)])
    async def force_off(analysis_id: int):
        try:
            if not scanner or not await scanner.force_off(analysis_id):
                raise HTTPException(409, "This scan is not running.")
        except vm_module.VMError as error:
            raise HTTPException(502, f"The VM could not be switched off: {error}") from None
        return Response(status_code=204)

    @app.post("/api/queue/resume", status_code=204, dependencies=[Depends(own_page)])
    async def resume_queue():
        if not scanner:
            raise HTTPException(409)
        scanner.resume()
        return Response(status_code=204)

    @app.post("/api/scanner/recheck", dependencies=[Depends(own_page)])
    async def recheck():
        """After a failed reset: try it again."""
        if not scanner:
            raise HTTPException(409)
        try:
            return {"blocked": await scanner.recheck()}
        except Busy:
            raise HTTPException(409, "A scan is running.") from None

    @app.websocket("/ws/analyses/{analysis_id}")
    async def stream(websocket: WebSocket, analysis_id: int):
        if websocket.headers.get("origin") not in origins:
            await websocket.close(code=1008)
            return
        analysis = db.get_analysis(analysis_id)
        if not analysis:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        # Subscribe before reading what is stored, so nothing falls in between.
        queue = live.subscribe(analysis_id)
        try:
            stored = db.get_events(analysis_id)
            await websocket.send_json({
                "type": "snapshot", "analysis": analysis, "events": stored,
                "detections": rules.detections_for(db, analysis_id)})
            last_id = stored[-1]["id"] if stored else 0

            async def forward():
                nonlocal last_id
                while True:
                    message = await queue.get()
                    if message["type"] == "events":
                        fresh = [e for e in message["events"] if e["id"] > last_id]
                        if not fresh:
                            continue
                        last_id = fresh[-1]["id"]
                        message = {"type": "events", "events": fresh}
                    await websocket.send_json(message)

            async def until_closed():
                while True:
                    await websocket.receive_text()

            tasks = [asyncio.create_task(forward()), asyncio.create_task(until_closed())]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                if task.exception() and not isinstance(task.exception(), WebSocketDisconnect):
                    raise task.exception()
        except WebSocketDisconnect:
            pass
        finally:
            live.unsubscribe(analysis_id, queue)

    if DIST.is_dir():
        app.mount("/", DashboardFiles(directory=DIST, html=True), name="dashboard")
    return app
