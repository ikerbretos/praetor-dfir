"""Cargador dinámico de plugins personalizados (.yaml/.yml declarativos y .py)."""

import importlib.util
import inspect
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from backend.modules.base import ForensicPlugin, PluginRunResult
from backend.modules.common import (
    finish_module_run,
    insert_artifacts_batch,
    parse_csv_rows,
    run_cli_command,
    start_module_run,
)


class YAMLPluginMapping(BaseModel):
    timestamp_utc: str = ""
    path: str = ""
    name: str = ""
    user: str = ""
    host: str = ""
    summary: str = ""


class YAMLPluginSchema(BaseModel):
    module_id: str = Field(..., min_length=2)
    name: str = Field(..., min_length=2)
    category: str = "custom"
    description: str = ""
    executable_name: str = Field(..., min_length=1)
    download_url: str = ""
    github_repo: str = ""
    asset_pattern: str = ""
    direct_url: str = ""
    install_method: str = ""
    version_args: list[str] = ["--version"]
    command_args: list[str] = Field(default_factory=list)
    output_format: str = Field("csv", pattern="^(csv|json)$")
    output_glob: str = "*.csv"
    artifact_type: str = "custom_artifact"
    report_category: str = "Plugins Personalizados"
    report_priority: int = 2
    is_raw_filesystem: bool = False
    mapping: YAMLPluginMapping = Field(default_factory=YAMLPluginMapping)


class GenericYAMLPlugin(ForensicPlugin):
    """Plugin genérico ejecutado a partir de una definición declarativa YAML."""

    def __init__(self, spec: YAMLPluginSchema, source_file: Path) -> None:
        self.spec = spec
        self.source_file = source_file
        self.module_id = spec.module_id
        self.name = spec.name
        self.category = spec.category
        self.description = spec.description
        self.executable_name = spec.executable_name
        self.download_url = ""
        self.github_repo = spec.github_repo
        self.asset_pattern = spec.asset_pattern
        self.direct_url = spec.direct_url
        self.install_method = spec.install_method or ("github" if spec.github_repo else ("direct_url" if spec.direct_url else "manual"))
        self.version_args = spec.version_args
        self.report_category = spec.report_category
        self.report_priority = spec.report_priority
        self.is_raw_filesystem = spec.is_raw_filesystem

    def run(
        self,
        case_db_path: Path,
        evidence_path: Path,
        output_dir: Path,
        actor: str = "system",
        **kwargs: Any,
    ) -> PluginRunResult:
        evidence_id = kwargs.get("evidence_id")
        exe = self.resolve_executable(kwargs.get("custom_path"))
        if not exe:
            return PluginRunResult(
                module_id=self.module_id,
                success=False,
                error_message=f"{self.executable_name} no encontrado. Configúralo en Ajustes.",
            )

        out_dir = output_dir / self.module_id
        out_dir.mkdir(parents=True, exist_ok=True)
        args = [
            a.replace("{evidence}", str(evidence_path)).replace("{input}", str(evidence_path)).replace("{output}", str(out_dir)).replace("{exe}", str(exe))
            for a in self.spec.command_args
        ]
        cmd = [str(exe), *args]
        run_id = start_module_run(case_db_path, self.module_id, evidence_id, " ".join(cmd))
        try:
            rc, _out, err, cmd_str = run_cli_command(cmd)
            if rc != 0:
                finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, cmd_str, err[:500], actor=actor)
                return PluginRunResult(module_id=self.module_id, success=False, command=cmd_str, error_message=err[:500])

            total, files = self.ingest_outputs(case_db_path, out_dir, evidence_id=evidence_id)
            finish_module_run(case_db_path, run_id, self.module_id, "completed", total, cmd_str, actor=actor)
            return PluginRunResult(
                module_id=self.module_id,
                success=True,
                command=cmd_str,
                records_ingested=total,
                output_files=files,
            )
        except Exception as exc:
            finish_module_run(case_db_path, run_id, self.module_id, "failed", 0, error_message=str(exc), actor=actor)
            return PluginRunResult(module_id=self.module_id, success=False, error_message=str(exc))

    def ingest_outputs(self, case_db_path: Path, out_dir: Path, evidence_id: str | None = None) -> tuple[int, list[str]]:
        files = list(out_dir.rglob(self.spec.output_glob))
        total = 0
        for f in files:
            if self.spec.output_format == "csv":
                rows = parse_csv_rows(f, self._map_dict_row)
            else:
                data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
                items = data if isinstance(data, list) else [data]
                rows = [self._map_dict_row(i) for i in items if isinstance(i, dict)]
            total += insert_artifacts_batch(case_db_path, rows, evidence_id=evidence_id)
        return total, [str(f) for f in files]

    def _map_dict_row(self, row: dict[str, Any]) -> dict[str, Any]:
        m = self.spec.mapping
        ts = str(row.get(m.timestamp_utc, "")) if m.timestamp_utc else ""
        path = str(row.get(m.path, "")) if m.path else ""
        name = str(row.get(m.name, "")) if m.name else self.module_id
        user = str(row.get(m.user, "")) if m.user else ""
        host = str(row.get(m.host, "")) if m.host else ""
        summary = str(row.get(m.summary, "")) if m.summary else f"{self.name}: {name}"
        return {
            "artifact_type": self.spec.artifact_type,
            "source_module": self.module_id,
            "timestamp_utc": ts,
            "path": path,
            "name": name,
            "user": user,
            "host": host,
            "summary": summary,
            "raw": dict(row),
        }


def load_custom_plugins_from_dir(custom_dir: Path) -> list[ForensicPlugin]:
    """Descubre y carga plugins .yaml/.yml y .py desde custom_dir."""
    loaded: list[ForensicPlugin] = []
    if not custom_dir.is_dir():
        return loaded

    for yaml_file in sorted(list(custom_dir.glob("*.yaml")) + list(custom_dir.glob("*.yml"))):
        try:
            raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            spec = YAMLPluginSchema(**raw)
            loaded.append(GenericYAMLPlugin(spec, yaml_file))
        except Exception:
            continue

    for py_file in sorted(custom_dir.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        try:
            mod_name = f"praetor_custom_{py_file.stem}"
            spec_py = importlib.util.spec_from_file_location(mod_name, str(py_file))
            if not spec_py or not spec_py.loader:
                continue
            mod = importlib.util.module_from_spec(spec_py)
            spec_py.loader.exec_module(mod)
            for _name, obj in inspect.getmembers(mod, inspect.isclass):
                if issubclass(obj, ForensicPlugin) and obj is not ForensicPlugin and obj is not GenericYAMLPlugin:
                    loaded.append(obj())
        except Exception:
            continue

    return loaded

