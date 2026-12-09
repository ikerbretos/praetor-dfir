"""Registro central de plugins forenses y configuración de herramientas CLI."""

from dataclasses import asdict
import json
import threading
import time
from pathlib import Path
from typing import Any

from backend.core.audit import utc_now_iso
from backend.core.config import settings
from backend.core.database import get_global_db, init_global_db
from backend.modules.base import ForensicPlugin, invalidate_which_cache


class PluginRegistry:
    """Gestiona el registro, consulta y configuración de plugins forenses."""

    def __init__(self, global_db_path: Path | None = None) -> None:
        self._plugins: dict[str, ForensicPlugin] = {}
        self.global_db_path = global_db_path or settings.global_db_path
        self._manifest_cache: tuple[int, dict[str, Any]] = (-1, {})
        self._status_cache: tuple[float, tuple[Any, ...], list[dict[str, Any]]] | None = None
        self._lock = threading.Lock()
        init_global_db(self.global_db_path)

    def invalidate_cache(self) -> None:
        with self._lock:
            self._status_cache = None
            self._manifest_cache = (-1, {})
        invalidate_which_cache()

    def _read_manifest_cached(self) -> dict[str, Any]:
        mpath = settings.tools_dir / "modules_manifest.json"
        if not mpath.is_file():
            return {}
        try:
            mtime_ns = mpath.stat().st_mtime_ns
            if self._manifest_cache[0] == mtime_ns:
                return self._manifest_cache[1]
            data = json.loads(mpath.read_text(encoding="utf-8"))
            mods = data.get("modules") if isinstance(data, dict) else {}
            if isinstance(mods, dict):
                self._manifest_cache = (mtime_ns, mods)
                return mods
        except Exception:
            pass
        return {}

    def register(self, plugin: ForensicPlugin) -> None:
        """Registra una instancia de plugin por su module_id."""
        if not plugin.module_id:
            raise ValueError("El plugin debe definir un module_id no vacío.")
        self._plugins[plugin.module_id] = plugin
        self.invalidate_cache()

    def get(self, module_id: str) -> ForensicPlugin | None:
        """Obtiene un plugin registrado."""
        return self._plugins.get(module_id)

    def set_tool_path(
        self,
        module_id: str,
        executable_path: str,
        is_enabled: bool = True,
        detected_version: str | None = None,
    ) -> dict[str, Any]:
        """Guarda la ruta personalizada de una herramienta CLI y actualiza su estado."""
        plugin = self.get(module_id)
        if not plugin:
            raise ValueError(f"Módulo no registrado: {module_id}")

        status = plugin.check_availability(custom_path=executable_path)
        ver = detected_version if detected_version is not None else status.version
        now = utc_now_iso()

        with get_global_db(self.global_db_path) as conn:
            existing_ver = ""
            if not ver:
                row = conn.execute("SELECT detected_version FROM tool_configs WHERE tool_id = ?", (module_id,)).fetchone()
                existing_ver = str(row["detected_version"] or "") if row else ""
            final_ver = ver or existing_ver
            conn.execute(
                """
                INSERT INTO tool_configs (
                    tool_id, executable_path, is_enabled, last_checked_utc, detected_version, is_available
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(tool_id) DO UPDATE SET
                    executable_path = excluded.executable_path,
                    is_enabled = excluded.is_enabled,
                    last_checked_utc = excluded.last_checked_utc,
                    detected_version = excluded.detected_version,
                    is_available = excluded.is_available
                """,
                (
                    module_id,
                    executable_path,
                    1 if is_enabled else 0,
                    now,
                    final_ver,
                    1 if status.is_available else 0,
                ),
            )
        status.version = final_ver
        self.invalidate_cache()
        return asdict(status)

    def list_statuses(self) -> list[dict[str, Any]]:
        """Devuelve el estado de disponibilidad de todos los plugins sin lanzar subprocesos (<10 ms)."""
        mpath = settings.tools_dir / "modules_manifest.json"
        m_mtime = mpath.stat().st_mtime_ns if mpath.is_file() else -1
        db_mtime = self.global_db_path.stat().st_mtime_ns if self.global_db_path.is_file() else -1
        cache_sig = (len(self._plugins), m_mtime, db_mtime)
        now = time.monotonic()
        with self._lock:
            if self._status_cache and now < self._status_cache[0] and self._status_cache[1] == cache_sig:
                return [dict(item) for item in self._status_cache[2]]

        saved_configs: dict[str, dict[str, Any]] = {}
        with get_global_db(self.global_db_path) as conn:
            rows = conn.execute("SELECT * FROM tool_configs").fetchall()
            for row in rows:
                saved_configs[row["tool_id"]] = dict(row)

        manifest_mods = self._read_manifest_cached()
        results: list[dict[str, Any]] = []
        for module_id, plugin in self._plugins.items():
            cfg = saved_configs.get(module_id, {})
            custom_path = cfg.get("executable_path") or None
            if not custom_path:
                m_path = (manifest_mods.get(module_id) or {}).get("binary_path")
                if m_path and Path(str(m_path)).is_file():
                    custom_path = str(m_path)
            status = plugin.check_availability(custom_path=custom_path)
            data = asdict(status)
            if status.is_available and not data.get("version"):
                m_ver = str((manifest_mods.get(module_id) or {}).get("installed_version") or "")
                data["version"] = m_ver or str(cfg.get("detected_version") or "")
            data["is_enabled"] = bool(cfg.get("is_enabled", 1))
            results.append(data)

        with self._lock:
            self._status_cache = (now + 30.0, cache_sig, [dict(item) for item in results])
        return results


plugin_registry = PluginRegistry()


def register_builtin_plugins(registry: PluginRegistry) -> None:
    """Registra todos los plugins forenses integrados en PRAETOR DFIR."""
    from backend.modules.browsers_mail_meta import (
        EmailParserPlugin,
        ExifToolPlugin,
        FirefoxPlugin,
        HindsightPlugin,
    )
    from backend.modules.carving import BulkExtractorPlugin, PhotoRecPlugin
    from backend.modules.evidence_tsk import EvidenceTSKPlugin
    from backend.modules.ez_tools import (
        AmcacheParserPlugin,
        AppCompatCacheParserPlugin,
        EvtxECmdPlugin,
        JLECmdPlugin,
        LECmdPlugin,
        MFTECmdPlugin,
        PECmdPlugin,
        RBCmdPlugin,
        RECmdPlugin,
        SBECmdPlugin,
        SrumECmdPlugin,
        WxTCmdPlugin,
    )
    from backend.modules.memory_mobile import AleappPlugin, IleappPlugin, Volatility3Plugin
    from backend.modules.threat_detection import ChainsawPlugin, HayabusaPlugin, YaraPlugin
    from backend.modules.timeline_plaso import PlasoPlugin
    from backend.modules.linux_artifacts import LinuxArtifactsPlugin
    from backend.modules.dissect_runner import DissectRunnerPlugin
    from backend.modules.mac_apt_runner import MacAptPlugin

    for cls in [
        EvidenceTSKPlugin,
        MFTECmdPlugin,
        RBCmdPlugin,
        LECmdPlugin,
        JLECmdPlugin,
        SBECmdPlugin,
        RECmdPlugin,
        WxTCmdPlugin,
        PECmdPlugin,
        AmcacheParserPlugin,
        AppCompatCacheParserPlugin,
        SrumECmdPlugin,
        EvtxECmdPlugin,
        PhotoRecPlugin,
        BulkExtractorPlugin,
        HayabusaPlugin,
        ChainsawPlugin,
        YaraPlugin,
        HindsightPlugin,
        FirefoxPlugin,
        EmailParserPlugin,
        ExifToolPlugin,
        PlasoPlugin,
        Volatility3Plugin,
        AleappPlugin,
        IleappPlugin,
        LinuxArtifactsPlugin,
        DissectRunnerPlugin,
        MacAptPlugin,
    ]:
        registry.register(cls())


register_builtin_plugins(plugin_registry)


CUSTOM_PLUGINS_DIR = Path(__file__).resolve().parent.parent.parent / "plugins" / "custom"


def reload_custom_plugins(registry: PluginRegistry, custom_dir: Path | None = None) -> list[str]:
    """Carga o recarga en caliente los plugins personalizados desde plugins/custom/."""
    from backend.modules.custom_loader import load_custom_plugins_from_dir

    dirs = [custom_dir] if custom_dir else [CUSTOM_PLUGINS_DIR]
    if not custom_dir and settings.custom_plugins_dir not in dirs:
        dirs.append(settings.custom_plugins_dir)

    loaded_ids: list[str] = []
    for target_dir in dirs:
        for plugin in load_custom_plugins_from_dir(target_dir):
            registry.register(plugin)
            loaded_ids.append(plugin.module_id)
    return loaded_ids


reload_custom_plugins(plugin_registry)



def get_saved_tool_path(registry: PluginRegistry, module_id: str) -> str | None:
    """Devuelve la ruta executable_path guardada en tool_configs para un módulo."""
    with get_global_db(registry.global_db_path) as conn:
        row = conn.execute("SELECT executable_path FROM tool_configs WHERE tool_id = ?", (module_id,)).fetchone()
        if row and row["executable_path"]:
            return str(row["executable_path"])
    return None
