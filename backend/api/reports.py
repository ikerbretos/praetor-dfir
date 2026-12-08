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
from backend.core.report_generator import ReportGenerator

router = APIRouter(prefix="/api/cases/{case_id}/reports", tags=["reports"])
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
def export_pdf(case_id: str, actor: str = "perito") -> FileResponse:
    db_path = _get_case_db_path(case_id)
    out_file = db_path.parent / "reports" / f"informe_{case_id}.pdf"
    ReportGenerator(db_path).export_pdf(out_file, actor=actor)
    return FileResponse(path=str(out_file), filename=f"PRAETOR_Informe_{case_id}.pdf", media_type="application/pdf")


@router.get("/export/docx")
def export_docx(case_id: str, actor: str = "perito") -> FileResponse:
    db_path = _get_case_db_path(case_id)
    out_file = db_path.parent / "reports" / f"informe_{case_id}.docx"
    ReportGenerator(db_path).export_docx(out_file, actor=actor)
    return FileResponse(
        path=str(out_file),
        filename=f"PRAETOR_Informe_{case_id}.docx",
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
