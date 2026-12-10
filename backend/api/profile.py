"""Endpoints REST para Perfil del Perito, Selector Nativo y Configuración IA."""

import json
import subprocess
import sys
import urllib.request
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

from backend.core.audit import utc_now_iso
from backend.core.database import get_global_db, init_global_db

router = APIRouter(tags=["profile"])
settings_router = APIRouter(prefix="/api/settings", tags=["settings"])


class ExaminerProfile(BaseModel):
    full_name: str = ""
    collegiate_number: str = ""
    qualification: str = ""
    company: str = ""
    city: str = ""
    email: str = ""


class PickPathRequest(BaseModel):
    mode: str = "file"


class AISettings(BaseModel):
    ai_provider: str = "ollama"
    ai_model: str = ""
    ai_api_key: str = ""
    ai_base_url: str = "http://127.0.0.1:11434"
    # Compatibilidad hacia atrás
    mode: str = "ollama"
    model_name: str = ""
    ollama_url: str = "http://127.0.0.1:11434"
    gguf_path: str = ""


@router.get("/api/profile")
def get_profile() -> dict[str, Any]:
    init_global_db()
    with get_global_db() as conn:
        row = conn.execute("SELECT * FROM examiner_profile WHERE id = 1").fetchone()
        if row:
            return dict(row)
    return {"full_name": "", "collegiate_number": "", "qualification": "", "company": "", "city": "", "email": ""}


@router.put("/api/profile")
def update_profile(payload: ExaminerProfile) -> dict[str, Any]:
    init_global_db()
    now = utc_now_iso()
    with get_global_db() as conn:
        conn.execute(
            """
            INSERT INTO examiner_profile (
                id, full_name, collegiate_number, qualification, company, city, email, updated_at_utc
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                full_name = excluded.full_name,
                collegiate_number = excluded.collegiate_number,
                qualification = excluded.qualification,
                company = excluded.company,
                city = excluded.city,
                email = excluded.email,
                updated_at_utc = excluded.updated_at_utc
            """,
            (payload.full_name, payload.collegiate_number, payload.qualification, payload.company, payload.city, payload.email, now),
        )
    return get_profile()


@router.post("/api/system/pick-path")
def pick_local_path(payload: PickPathRequest) -> dict[str, str]:
    """Abre selector nativo en subproceso Python aislado con -topmost para no bloquear Uvicorn."""
    fn = "askdirectory(title='Seleccionar carpeta de evidencia')" if payload.mode == "dir" else "askopenfilename(title='Seleccionar imagen o archivo de evidencia')"
    code = (
        "import tkinter as tk; from tkinter import filedialog; "
        "r = tk.Tk(); r.withdraw(); r.attributes('-topmost', True); r.update(); "
        f"p = filedialog.{fn}; r.destroy(); print(p or '')"
    )
    try:
        from backend.modules.common import hidden_subprocess_kwargs
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=120,
            **hidden_subprocess_kwargs(),
        )
        return {"path": (proc.stdout or "").strip()}
    except Exception as exc:
        return {"path": "", "error": str(exc)}


def _mask_api_key(key: str) -> str:
    k = (key or "").strip()
    if not k:
        return ""
    if len(k) <= 8:
        return "****"
    return f"{k[:4]}...{k[-4:]}"


def _is_masked_key(val: str, real_key: str) -> bool:
    v = (val or "").strip()
    return bool(v and real_key and (v == _mask_api_key(real_key) or v == "****"))


def get_raw_ai_settings() -> dict[str, Any]:
    init_global_db()
    defaults: dict[str, Any] = {
        "ai_provider": "ollama",
        "ai_model": "",
        "ai_api_key": "",
        "ai_base_url": "http://127.0.0.1:11434",
        "mode": "ollama",
        "model_name": "",
        "ollama_url": "http://127.0.0.1:11434",
        "gguf_path": "",
    }
    with get_global_db() as conn:
        row = conn.execute("SELECT value FROM app_settings WHERE key = 'ai_settings'").fetchone()
        if row:
            try:
                saved = json.loads(row["value"])
                defaults.update(saved)
                if not defaults["ai_provider"] and saved.get("mode"):
                    defaults["ai_provider"] = saved["mode"]
                if not defaults["ai_model"] and saved.get("model_name"):
                    defaults["ai_model"] = saved["model_name"]
                if not defaults["ai_base_url"] and saved.get("ollama_url"):
                    defaults["ai_base_url"] = saved["ollama_url"]
            except Exception:
                pass
    return defaults


def _masked_ai_response(cfg: dict[str, Any]) -> dict[str, Any]:
    raw_key = str(cfg.get("ai_api_key") or "")
    out = dict(cfg)
    out["ai_api_key"] = _mask_api_key(raw_key)
    out["has_api_key"] = bool(raw_key)
    return out


@settings_router.get("")
@settings_router.get("/ai")
def get_ai_settings() -> dict[str, Any]:
    return _masked_ai_response(get_raw_ai_settings())


@settings_router.put("/ai")
def update_ai_settings(payload: AISettings) -> dict[str, Any]:
    init_global_db()
    current = get_raw_ai_settings()
    data = payload.model_dump()
    existing_key = str(current.get("ai_api_key") or "")
    if _is_masked_key(data.get("ai_api_key", ""), existing_key):
        data["ai_api_key"] = existing_key
    now = utc_now_iso()
    with get_global_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value, updated_at_utc) VALUES ('ai_settings', ?, ?)",
            (json.dumps(data), now),
        )
    return _masked_ai_response(data)


class AITestRequest(BaseModel):
    ai_provider: str | None = None
    ai_model: str | None = None
    ai_base_url: str | None = None
    ai_api_key: str | None = None


@router.post("/api/ai/test")
@settings_router.post("/ai/test")
def test_ai_endpoint(payload: AITestRequest | None = None) -> dict[str, Any]:
    from backend.core.ai_reporter import check_ai_connection

    saved = get_raw_ai_settings()
    p_dict = payload.model_dump(exclude_none=True) if payload else {}
    provider = p_dict.get("ai_provider") or saved.get("ai_provider") or "ollama"
    model = p_dict.get("ai_model") if p_dict.get("ai_model") is not None else (saved.get("ai_model") or "")
    base_url = p_dict.get("ai_base_url") if p_dict.get("ai_base_url") is not None else (saved.get("ai_base_url") or "")
    raw_key = str(saved.get("ai_api_key") or "")
    req_key = p_dict.get("ai_api_key")
    if req_key is None or _is_masked_key(req_key, raw_key):
        api_key = raw_key
    else:
        api_key = req_key
    return check_ai_connection(provider=provider, model_name=model, base_url=base_url, api_key=api_key)


@router.get("/api/ai/ollama-models")
@settings_router.get("/ai/ollama-models")
def list_ollama_models(ollama_url: str = "http://127.0.0.1:11434") -> dict[str, Any]:
    try:
        with urllib.request.urlopen(f"{ollama_url.rstrip('/')}/api/tags", timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
            models = []
            for m in data.get("models", []):
                name = m.get("name")
                if not name:
                    continue
                size_bytes = int(m.get("size") or 0)
                size_gb = round(size_bytes / (1024 ** 3), 2)
                models.append({"name": name, "size": size_bytes, "size_gb": size_gb})
            return {"ok": True, "models": models}
    except Exception as exc:
        return {"ok": False, "models": [], "error": f"Ollama no accesible en {ollama_url}: {exc}"}


class TSASettings(BaseModel):
    tsa_url: str = "https://freetsa.org/tsr"


@settings_router.get("/tsa")
def get_tsa_settings() -> dict[str, str]:
    from backend.core.tsa import get_configured_tsa_url

    return {"tsa_url": get_configured_tsa_url()}


@settings_router.put("/tsa")
def update_tsa_settings(payload: TSASettings) -> dict[str, str]:
    from backend.core.tsa import set_configured_tsa_url

    return {"tsa_url": set_configured_tsa_url(payload.tsa_url)}
