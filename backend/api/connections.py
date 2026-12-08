"""Endpoints REST para el módulo Conexiones (Grafo Interactivo de correlación forense)."""

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from backend.core.cache import cached_by_db
from backend.core.case_manager import CaseManager
from backend.core.connections_engine import (
    build_graph,
    get_edge_details,
    get_node_details,
    list_entities,
)

router = APIRouter(prefix="/api/cases/{case_id}/connections", tags=["connections"])
case_manager = CaseManager()


def _get_case_db_path(case_id: str) -> Path:
    case = case_manager.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    return Path(case["db_path"])


def _parse_entity_types(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    return parts or None


@router.get("/graph")
def api_connections_graph(
    case_id: str,
    entity_types: str = Query("user,email,file,domain,network_device"),
    center_node_id: str = Query(""),
    depth: int = Query(1, ge=1, le=2),
    min_weight: int = Query(1, ge=1),
    max_nodes: int = Query(120, ge=10, le=500),
    exclude_system_accounts: bool = Query(True),
    q: str = Query(""),
    evidence_id: str = Query(""),
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    key = f"{entity_types}|{center_node_id}|{depth}|{min_weight}|{max_nodes}|{exclude_system_accounts}|{q}|{evidence_id}"
    return cached_by_db(
        "connections_graph",
        db_path,
        key,
        lambda: build_graph(
            case_db_path=db_path,
            entity_types=_parse_entity_types(entity_types),
            center_node_id=center_node_id,
            depth=depth,
            min_weight=min_weight,
            max_nodes=max_nodes,
            exclude_system_accounts=exclude_system_accounts,
            q=q,
            evidence_id=evidence_id,
        ),
    )


@router.get("/entities")
def api_connections_entities(
    case_id: str,
    entity_types: str = Query("user,email,file,domain,network_device"),
    exclude_system_accounts: bool = Query(True),
    q: str = Query(""),
    limit: int = Query(120, ge=1, le=500),
    evidence_id: str = Query(""),
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    return list_entities(
        case_db_path=db_path,
        entity_types=_parse_entity_types(entity_types),
        exclude_system_accounts=exclude_system_accounts,
        q=q,
        limit=limit,
        evidence_id=evidence_id,
    )


@router.get("/node/{node_id}")
def api_connections_node(
    case_id: str,
    node_id: str,
    exclude_system_accounts: bool = Query(True),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    res = get_node_details(
        case_db_path=db_path,
        node_id=node_id,
        exclude_system_accounts=exclude_system_accounts,
        page=page,
        page_size=page_size,
    )
    if not res:
        raise HTTPException(status_code=404, detail="Nodo no encontrado")
    return res


@router.get("/edge/{edge_id}")
def api_connections_edge(
    case_id: str,
    edge_id: str,
    exclude_system_accounts: bool = Query(True),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> dict[str, Any]:
    db_path = _get_case_db_path(case_id)
    res = get_edge_details(
        case_db_path=db_path,
        edge_id=edge_id,
        exclude_system_accounts=exclude_system_accounts,
        page=page,
        page_size=page_size,
    )
    if not res:
        raise HTTPException(status_code=404, detail="Arista no encontrada")
    return res
