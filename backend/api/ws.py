"""WebSocket en tiempo real y endpoints de ejecución selectiva de módulos y correlación."""

import asyncio
from pathlib import Path
from typing import Any
import uuid

from fastapi import APIRouter, BackgroundTasks, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from backend.core.case_manager import CaseManager
from backend.core.correlator import IncidentCorrelator
from backend.core.database import get_case_db
from backend.core.task_runner import (
    get_analysis_status,
    init_analysis_task,
    run_modules_parallel,
    ws_manager,
)

router = APIRouter(tags=["execution"])
case_manager = CaseManager()


class RunModulesRequest(BaseModel):
    evidence_path: str | None = None
    evidence_id: str | None = None
    selected_modules: list[str] | None = None
    module_ids: list[str] | None = None
    actor: str = "perito"


@router.get("/api/cases/{case_id}/analysis-status")
def case_analysis_status(case_id: str) -> dict[str, Any]:
    return get_analysis_status(case_id)


@router.websocket("/ws")
async def global_websocket(websocket: WebSocket) -> None:
    ws_manager.set_loop(asyncio.get_running_loop())
    await ws_manager.connect("__global__", websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect("__global__", websocket)


@router.websocket("/ws/cases/{case_id}")
async def case_websocket(websocket: WebSocket, case_id: str) -> None:
    ws_manager.set_loop(asyncio.get_running_loop())
    await ws_manager.connect(case_id, websocket)
    snapshot = get_analysis_status(case_id)
    if snapshot.get("status") != "idle":
        try:
            await websocket.send_json({"type": "status_snapshot", "status_snapshot": snapshot})
        except Exception:
            pass
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(case_id, websocket)


@router.post("/api/cases/{case_id}/run-modules")
async def run_case_modules(
    case_id: str,
    payload: RunModulesRequest,
    background_tasks: BackgroundTasks,
) -> dict[str, Any]:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")

    modules = payload.selected_modules or payload.module_ids or []
    if not modules:
        raise HTTPException(status_code=422, detail="Debe seleccionar al menos un módulo.")

    case_db_path = Path(case["db_path"])
    ev_path_str = payload.evidence_path
    if not ev_path_str and payload.evidence_id:
        with get_case_db(case_db_path) as conn:
            row = conn.execute("SELECT source_path FROM evidences WHERE evidence_id = ?", (payload.evidence_id,)).fetchone()
            if row:
                ev_path_str = row["source_path"]

    if not ev_path_str:
        raise HTTPException(status_code=422, detail="Debe indicar evidence_path o evidence_id válido.")

    task_id = uuid.uuid4().hex[:10]
    ev_path = Path(ev_path_str)
    init_analysis_task(case_id=case_id, task_id=task_id, module_ids=modules, evidence_name=ev_path.name)

    output_dir = case_db_path.parent / "module_outputs"
    loop = asyncio.get_running_loop()

    background_tasks.add_task(
        run_modules_parallel,
        case_id=case_id,
        case_db_path=case_db_path,
        evidence_path=ev_path,
        output_dir=output_dir,
        module_ids=modules,
        actor=payload.actor,
        evidence_id=payload.evidence_id,
        loop=loop,
        task_id=task_id,
    )
    return {
        "status": "queued",
        "task_id": task_id,
        "case_id": case_id,
        "selected_modules": modules,
        "evidence_id": payload.evidence_id,
    }


@router.post("/api/cases/{case_id}/correlate")
def run_correlation(case_id: str, actor: str = "perito") -> dict[str, Any]:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    correlator = IncidentCorrelator(Path(case["db_path"]))
    alerts = correlator.run_all(actor=actor)
    return {"alerts_generated": len(alerts), "alerts": alerts}
