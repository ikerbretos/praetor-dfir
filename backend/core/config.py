"""Configuración centralizada de PRAETOR DFIR."""

import os
import sys
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BASE_DIR.parent


def is_installed_mode() -> bool:
    """Detecta si la aplicación se ejecuta como instalación Windows (Program Files / launcher)."""
    if os.environ.get("PRAETOR_INSTALLED", "").strip().lower() in ("1", "true", "yes"):
        return True
    if (REPO_ROOT / ".installed").is_file() or (BASE_DIR / ".installed").is_file():
        return True
    if sys.platform == "win32" and "program files" in str(REPO_ROOT).lower():
        return True
    return False


def get_default_data_dir() -> Path:
    """Devuelve el directorio de datos escribible en modo instalado (%LOCALAPPDATA%\\PRAETOR-DFIR)."""
    override = os.environ.get("PRAETOR_DATA_DIR", "").strip()
    if override:
        return Path(override)
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
        return base / "PRAETOR-DFIR"
    return Path.home() / ".local" / "share" / "PRAETOR-DFIR"


_INSTALLED = is_installed_mode()
_DATA_ROOT = get_default_data_dir() if _INSTALLED else REPO_ROOT
_CASES_ROOT = (_DATA_ROOT / "cases") if _INSTALLED else (BASE_DIR / "cases")


class Settings(BaseSettings):
    """Parámetros globales de configuración de la plataforma."""

    app_name: str = "PRAETOR DFIR"
    app_version: str = "0.1.0"
    app_slogan: str = "Rigor pericial. Precisión absoluta."
    github_repo: str = "ikerbretos/praetor-dfir"
    github_token: str = ""
    installed_mode: bool = _INSTALLED

    data_dir: Path = _DATA_ROOT
    cases_dir: Path = _CASES_ROOT
    tools_dir: Path = _DATA_ROOT / "tools"
    logs_dir: Path = _DATA_ROOT / "logs"
    custom_plugins_dir: Path = _DATA_ROOT / "plugins" / "custom"
    global_db_path: Path = _CASES_ROOT / "praetor_registry.db"

    host: str = "127.0.0.1"
    port: int = 8765

    model_config = SettingsConfigDict(
        env_prefix="PRAETOR_",
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
settings.cases_dir.mkdir(parents=True, exist_ok=True)
settings.tools_dir.mkdir(parents=True, exist_ok=True)
settings.logs_dir.mkdir(parents=True, exist_ok=True)

