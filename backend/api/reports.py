"""Endpoints REST para IA local y exportación de informes periciales PDF/DOCX."""

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from backend.core.ai_reporter import (
    generate_executive_summary,
    get_executive_summary,
    save_executive_summary,
)
from backend.core.case_manager import CaseManager
from backend.core.database import get_case_db
from backend.core.report_generator import ReportGenerator
from backend.core.tsa import list_case_timestamps, seal_case_hash_with_tsa

router = APIRouter(prefix="/api/cases/{case_id}/reports", tags=["reports"])
timestamps_router = APIRouter(prefix="/api/cases/{case_id}/timestamps", tags=["timestamps"])
case_manager = CaseManager()


def _get_case_db_path(case_id: str) -> Path:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return Path(case["db_path"])


class GenerateAIRequest(BaseModel):
    backend: str = "auto"
    model_path: str | None = None
    ollama_model: str = "qwen2.5:3b"
    ollama_url: str = "http://localhost:11434"
    actor: str = "perito"


class SaveSummaryRequest(BaseModel):
    text: str
    actor: str = "perito"


@router.post("/ai-summary")
def generate_ai_summary(case_id: str, payload: GenerateAIRequest) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    return generate_executive_summary(
        case_db_path=db_path,
        backend=payload.backend,
        model_path=payload.model_path,
        ollama_model=payload.ollama_model,
        ollama_url=payload.ollama_url,
        actor=payload.actor,
    )


@router.get("/summary")
def read_summary(case_id: str) -> dict[str, str]:
    db_path = _get_case_db_path(case_id)
    return {"text": get_executive_summary(db_path)}


@router.put("/summary")
def update_summary(case_id: str, payload: SaveSummaryRequest) -> dict[str, str]:
    db_path = _get_case_db_path(case_id)
    save_executive_summary(db_path, payload.text, actor=payload.actor)
    return {"status": "saved"}


@router.get("/export/pdf")
def export_pdf(
    case_id: str,
    actor: str = "perito",
    bookmarks_only: bool = False,
    include_audit_trail: bool = True,
) -> FileResponse:
    db_path = _get_case_db_path(case_id)
    out_file = db_path.parent / "reports" / f"informe_{case_id}.pdf"
    ReportGenerator(db_path).export_pdf(
        out_file,
        actor=actor,
        bookmarks_only=bookmarks_only,
        include_audit_trail=include_audit_trail,
    )
    return FileResponse(path=str(out_file), filename=f"PRAETOR_Informe_{case_id}.pdf", media_type="application/pdf")


@router.get("/export/docx")
def export_docx(
    case_id: str,
    actor: str = "perito",
    bookmarks_only: bool = False,
    include_audit_trail: bool = True,
) -> FileResponse:
    db_path = _get_case_db_path(case_id)
    out_file = db_path.parent / "reports" / f"informe_{case_id}.docx"
    ReportGenerator(db_path).export_docx(
        out_file,
        actor=actor,
        bookmarks_only=bookmarks_only,
        include_audit_trail=include_audit_trail,
    )
    return FileResponse(
        path=str(out_file),
        filename=f"PRAETOR_Informe_{case_id}.docx",
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )


class SealTimestampRequest(BaseModel):
    target_type: str = "audit_chain"
    tsa_url: str | None = None
    actor: str = "perito"


@timestamps_router.post("/seal")
def seal_case_timestamp(case_id: str, payload: SealTimestampRequest | None = None) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    req = payload or SealTimestampRequest()
    try:
        return seal_case_hash_with_tsa(
            case_db_path=db_path,
            target_type=req.target_type,
            tsa_url=req.tsa_url,
            actor=req.actor,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@timestamps_router.get("")
def get_case_timestamps(case_id: str) -> list[dict[str, Any]]:
    db_path = _get_case_db_path(case_id)
    return list_case_timestamps(db_path)


@timestamps_router.get("/{ts_id}/download")
def download_tsr_file(case_id: str, ts_id: int) -> FileResponse:
    db_path = _get_case_db_path(case_id)
    with get_case_db(db_path) as conn:
        row = conn.execute("SELECT tsr_path FROM timestamps WHERE id = ?", (ts_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Sello de tiempo no encontrado")
    tsr_path = Path(str(row["tsr_path"]))
    if not tsr_path.is_file():
        raise HTTPException(status_code=404, detail="Archivo .tsr no disponible en disco")
    return FileResponse(path=str(tsr_path), filename=tsr_path.name, media_type="application/timestamp-reply")
