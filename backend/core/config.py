"""Configuración centralizada de PRAETOR DFIR."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Parámetros globales de configuración de la plataforma."""

    app_name: str = "PRAETOR DFIR"
    app_version: str = "0.1.0"
    app_slogan: str = "Rigor pericial. Precisión absoluta."

    cases_dir: Path = BASE_DIR / "cases"
    tools_dir: Path = BASE_DIR / "tools"
    global_db_path: Path = BASE_DIR / "cases" / "praetor_registry.db"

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

