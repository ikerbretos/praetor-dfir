"""Taxonomía Forense Canónica Única (fuente de verdad para Windows, Linux/Ubuntu y macOS)."""

import re
from typing import Any

CANONICAL_CATEGORIES: list[dict[str, Any]] = [
    {"key": "deleted_files", "label": "Archivos Eliminados", "priority": 1},
    {"key": "usb_storage", "label": "Dispositivos USB y Almacenamiento", "priority": 2},
    {"key": "web_browsers", "label": "Navegación Web y Descargas", "priority": 2},
    {"key": "communications", "label": "Correo y Comunicaciones", "priority": 2},
    {"key": "execution_persistence", "label": "Ejecución, Comandos y Persistencia", "priority": 2},
    {"key": "user_activity", "label": "Documentos y Actividad de Usuario", "priority": 2},
    {"key": "logs_security", "label": "Logs, Red y Seguridad", "priority": 1},
    {"key": "system_info", "label": "Información del Sistema y Cuentas", "priority": 2},
    {"key": "filesystem_events", "label": "Sistema de Archivos y Eventos", "priority": 3},
    {"key": "ram_mobile", "label": "Memoria RAM y Móviles", "priority": 2},
]

CANONICAL_LABELS: set[str] = {c["label"] for c in CANONICAL_CATEGORIES}
KEY_TO_LABEL: dict[str, str] = {c["key"]: c["label"] for c in CANONICAL_CATEGORIES}
LABEL_TO_KEY: dict[str, str] = {c["label"]: c["key"] for c in CANONICAL_CATEGORIES}
CATEGORY_PRIORITY: dict[str, int] = {c["label"]: c["priority"] for c in CANONICAL_CATEGORIES}


from backend.core.artifact_classifier import classify_artifact as _classify_artifact_impl, normalize_logical_path


def to_logical_path(full_path: str, target_os: str = "any") -> str:
    """Elimina prefijos locales del servidor (.../extracted/<evidence_id>) devolviendo la ruta lógica."""
    return normalize_logical_path(full_path, target_os=target_os)


def classify_subartifact(
    module_id: str,
    artifact_type: str = "",
    target_os: str = "any",
    raw_source: str = "",
    logical_path: str = "",
) -> tuple[str, str]:
    """Clasificación estricta en 3 niveles delegada a artifact_classifier."""
    return _classify_artifact_impl(
        module_id=module_id,
        artifact_type=artifact_type,
        target_os=target_os,
        raw_source=raw_source,
        logical_path=logical_path,
    )


def classify_artifact(
    module_id: str,
    artifact_type: str = "",
    target_os: str = "any",
    raw_source: str = "",
) -> str:
    """Clasifica cualquier artefacto en una de las categorías forenses canónicas."""
    cat, _sub = classify_subartifact(module_id, artifact_type, target_os, raw_source)
    return cat
