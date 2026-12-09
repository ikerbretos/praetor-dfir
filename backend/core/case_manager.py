"""Gestor de casos forenses e integridad de evidencias."""

import hashlib
import uuid
from pathlib import Path
from typing import Any

from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.config import settings
from backend.core.database import get_case_db, get_global_db, init_case_db, init_global_db


def infer_evidence_type(path_obj: Path, provided_type: str = "") -> str:
    """Infiere el tipo forense de evidencia a partir de la ruta cuando el valor es genérico o vacío."""
    cleaned = (provided_type or "").strip()
    if cleaned and cleaned.lower() not in {"raw", "auto", "file"}:
        return cleaned

    if path_obj.is_dir():
        return "folder"

    ext = path_obj.suffix.lower()
    mapping = {
        ".pst": "outlook_pst",
        ".ost": "outlook_ost",
        ".msg": "outlook_msg",
        ".eml": "email_eml",
        ".emlx": "email_emlx",
        ".mbox": "email_mbox",
        ".olm": "outlook_olm",
        ".e01": "E01",
        ".ex01": "E01",
        ".aff4": "AFF4",
        ".vmdk": "VMDK",
        ".vhdx": "VHDX",
        ".mem": "memory_dump",
        ".dmp": "memory_dump",
    }
    return mapping.get(ext, cleaned or "raw")


def compute_file_hashes(file_path: Path, chunk_size: int = 8 * 1024 * 1024) -> dict[str, Any]:
    """Calcula MD5, SHA-256, SHA-512 y tamaño de un archivo de evidencia."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    total_bytes = 0

    with file_path.open("rb") as f:
        while chunk := f.read(chunk_size):
            total_bytes += len(chunk)
            md5.update(chunk)
            sha256.update(chunk)
            sha512.update(chunk)

    return {
        "size_bytes": total_bytes,
        "md5": md5.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
    }


class CaseManager:
    """Administra el ciclo de vida de los casos y sus evidencias."""

    def __init__(self, cases_dir: Path | None = None, global_db_path: Path | None = None) -> None:
        self.cases_dir = cases_dir or settings.cases_dir
        self.global_db_path = global_db_path or settings.global_db_path
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        init_global_db(self.global_db_path)

    def create_case(
        self,
        case_number: str,
        title: str,
        examiner: str,
        requester: str = "",
        description: str = "",
    ) -> dict[str, Any]:
        """Crea un nuevo caso, inicializa su base de datos y registra la auditoría."""
        case_id = str(uuid.uuid4())[:8]
        now = utc_now_iso()
        case_folder = self.cases_dir / f"case_{case_id}"
        case_folder.mkdir(parents=True, exist_ok=True)
        case_db_path = case_folder / f"case_{case_id}.db"

        init_case_db(case_db_path)

        with get_global_db(self.global_db_path) as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, case_number, title, description, requester,
                    examiner, status, db_path, created_at_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (case_id, case_number, title, description, requester, examiner, str(case_db_path), now, now),
            )

        with get_case_db(case_db_path) as conn:
            metadata = {
                "case_id": case_id,
                "case_number": case_number,
                "title": title,
                "description": description,
                "requester": requester,
                "examiner": examiner,
                "created_at_utc": now,
            }
            for k, v in metadata.items():
                conn.execute(
                    "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES (?, ?, ?)",
                    (k, str(v), now),
                )

        log_audit_event(
            case_db_path=case_db_path,
            actor=examiner,
            action="case_created",
            module="case_manager",
            details={"case_id": case_id, "case_number": case_number, "title": title},
        )

        return self.get_case(case_id)  # type: ignore[return-value]

    def list_cases(self) -> list[dict[str, Any]]:
        """Lista todos los casos registrados."""
        with get_global_db(self.global_db_path) as conn:
            rows = conn.execute("SELECT * FROM cases ORDER BY created_at_utc DESC").fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _case_id_candidates(case_id: str) -> tuple[str, str, str]:
        raw = (case_id or "").strip()
        bare = raw[5:] if raw.startswith("case_") else raw
        prefixed = f"case_{bare}"
        return raw, bare, prefixed

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        """Obtiene la ficha de un caso aceptando tanto <id> como case_<id>."""
        raw, bare, prefixed = self._case_id_candidates(case_id)
        with get_global_db(self.global_db_path) as conn:
            row = conn.execute(
                "SELECT * FROM cases WHERE case_id IN (?, ?, ?) LIMIT 1",
                (raw, bare, prefixed),
            ).fetchone()
            return dict(row) if row else None

    def update_case_status(self, case_id: str, status: str, actor: str = "system") -> dict[str, Any] | None:
        """Actualiza el estado de un caso (open / closed)."""
        case = self.get_case(case_id)
        if not case:
            return None
        now = utc_now_iso()
        with get_global_db(self.global_db_path) as conn:
            conn.execute(
                "UPDATE cases SET status = ?, updated_at_utc = ? WHERE case_id = ?",
                (status, now, case["case_id"]),
            )
        log_audit_event(
            case_db_path=Path(case["db_path"]),
            actor=actor,
            action=f"case_status_{status}",
            module="case_manager",
            details={"case_id": case_id, "new_status": status},
        )
        return self.get_case(case_id)

    def register_evidence(
        self,
        case_id: str,
        name: str,
        source_path: str,
        evidence_type: str,
        actor: str,
        notes: str = "",
    ) -> dict[str, Any]:
        """Registra una evidencia en el caso y calcula sus hashes si es un archivo."""
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Caso no encontrado: {case_id}")

        case_db_path = Path(case["db_path"])
        evidence_id = str(uuid.uuid4())[:8]
        now = utc_now_iso()
        path_obj = Path(source_path)
        resolved_type = infer_evidence_type(path_obj, evidence_type)

        hashes = {"size_bytes": 0, "md5": "", "sha256": "", "sha512": ""}
        integrity_status = "unverified"

        if path_obj.is_file():
            hashes = compute_file_hashes(path_obj)
            integrity_status = "verified"
        elif path_obj.is_dir():
            integrity_status = "directory"

        with get_case_db(case_db_path) as conn:
            conn.execute(
                """
                INSERT INTO evidences (
                    evidence_id, name, source_path, evidence_type,
                    size_bytes, md5, sha256, sha512, integrity_status, acquired_at_utc, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    name,
                    source_path,
                    resolved_type,
                    hashes["size_bytes"],
                    hashes["md5"],
                    hashes["sha256"],
                    hashes["sha512"],
                    integrity_status,
                    now,
                    notes,
                ),
            )
            row = conn.execute("SELECT * FROM evidences WHERE evidence_id = ?", (evidence_id,)).fetchone()

        log_audit_event(
            case_db_path=case_db_path,
            actor=actor,
            action="evidence_registered",
            module="case_manager",
            details={
                "evidence_id": evidence_id,
                "name": name,
                "source_path": source_path,
                "evidence_type": resolved_type,
                "sha256": hashes["sha256"],
                "integrity_status": integrity_status,
            },
        )
        return dict(row)

    def list_evidences(self, case_id: str) -> list[dict[str, Any]]:
        """Lista las evidencias registradas en un caso."""
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"Caso no encontrado: {case_id}")
        with get_case_db(Path(case["db_path"])) as conn:
            rows = conn.execute("SELECT * FROM evidences ORDER BY acquired_at_utc DESC").fetchall()
            return [dict(r) for r in rows]


    def update_case(
        self,
        case_id: str,
        case_number: str | None = None,
        title: str | None = None,
        examiner: str | None = None,
        requester: str | None = None,
        description: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any] | None:
        """Actualiza los datos de un expediente."""
        case = self.get_case(case_id)
        if not case:
            return None
        now = utc_now_iso()
        new_num = case_number if case_number is not None else case["case_number"]
        new_title = title if title is not None else case["title"]
        new_exam = examiner if examiner is not None else case["examiner"]
        new_req = requester if requester is not None else case["requester"]
        new_desc = description if description is not None else case["description"]
        new_stat = status if status is not None else case["status"]

        with get_global_db(self.global_db_path) as conn:
            conn.execute(
                """
                UPDATE cases
                SET case_number = ?, title = ?, examiner = ?, requester = ?, description = ?, status = ?, updated_at_utc = ?
                WHERE case_id = ?
                """,
                (new_num, new_title, new_exam, new_req, new_desc, new_stat, now, case_id),
            )
        log_audit_event(Path(case["db_path"]), new_exam, "case_updated", "case_manager", details={"case_id": case_id})
        return self.get_case(case_id)

    def delete_case(self, case_id: str) -> bool:
        """Elimina un expediente del registro y borra su carpeta y base de datos."""
        import shutil

        case = self.get_case(case_id)
        if not case:
            return False
        case_folder = Path(case["db_path"]).parent
        with get_global_db(self.global_db_path) as conn:
            conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
        if case_folder.is_dir():
            shutil.rmtree(case_folder, ignore_errors=True)
        return True
