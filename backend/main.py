"""Punto de entrada principal del backend FastAPI de PRAETOR DFIR."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.cases import router as cases_router
from backend.api.modules import router as modules_router, system_router as system_modules_router
from backend.api.emails import router as emails_router
from backend.api.connections import router as connections_router
from backend.api.filesystem import router as filesystem_router
from backend.api.media import router as media_router
from backend.api.ws import router as ws_router
from backend.api.analysis import router as analysis_router
from backend.api.reports import router as reports_router, timestamps_router
from backend.api.profile import router as profile_router, settings_router
from backend.core.config import settings
from backend.core.database import init_global_db

init_global_db()
from backend.core.tool_installer import auto_discover_tools
auto_discover_tools(probe_versions=False)

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=settings.app_slogan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(cases_router)
app.include_router(modules_router)
app.include_router(system_modules_router)

@app.get("/api/tools/status")
def alias_tools_status():
    from backend.api.modules import api_tools_status
    return api_tools_status()
app.include_router(emails_router)
app.include_router(connections_router)
app.include_router(filesystem_router)
app.include_router(media_router)
app.include_router(ws_router)
app.include_router(analysis_router)
app.include_router(reports_router)
app.include_router(timestamps_router)
app.include_router(profile_router)
app.include_router(settings_router)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "slogan": settings.app_slogan,
    }

# Modo producción integrado: servir frontend/dist si existe
from pathlib import Path
from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

_FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if (_FRONTEND_DIST / "index.html").is_file():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/")
    def serve_index() -> FileResponse:
        return FileResponse(str(_FRONTEND_DIST / "index.html"))

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/") or full_path.startswith("ws/"):
            raise HTTPException(status_code=404, detail="Not Found")
        target = _FRONTEND_DIST / full_path
        if full_path and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))



