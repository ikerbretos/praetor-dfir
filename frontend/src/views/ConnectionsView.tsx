import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import cytoscape, { Core } from "cytoscape";
import {
  Clock,
  Crosshair,
  Download,
  ExternalLink,
  Mail,
  Maximize2,
  Network,
  RotateCcw,
  Search,
  SearchCode,
} from "lucide-react";
import {
  CaseItem,
  DashboardEvidenceItem,
  ConnectionEdgeDetailResponse,
  ConnectionEntityType,
  ConnectionNodeDetailResponse,
  ConnectionNodeItem,
  ConnectionsGraphResponse,
  api,
} from "../api/client";

interface ConnectionsViewProps {
  activeCase: CaseItem;
  initialQuery?: string;
  onClearInitialQuery?: () => void;
  onSearchInExplorer?: (query: string) => void;
  onOpenEmail?: () => void;
  onOpenTimeline?: (artifactId: number) => void;
}

const ENTITY_META: Record<
  ConnectionEntityType,
  { label: string; color: string; bgClass: string; dotClass: string; shape: string }
> = {
  user: {
    label: "Usuarios / Personas",
    color: "#2563EB",
    bgClass: "bg-blue-50 text-blue-700 border-blue-200",
    dotClass: "bg-blue-600",
    shape: "ellipse",
  },
  email: {
    label: "Correos",
    color: "#7C3AED",
    bgClass: "bg-purple-50 text-purple-700 border-purple-200",
    dotClass: "bg-purple-600",
    shape: "round-rectangle",
  },
  file: {
    label: "Archivos Clave",
    color: "#EA580C",
    bgClass: "bg-orange-50 text-orange-700 border-orange-200",
    dotClass: "bg-orange-600",
    shape: "rectangle",
  },
  domain: {
    label: "Dominios Web",
    color: "#16A34A",
    bgClass: "bg-green-50 text-green-700 border-green-200",
    dotClass: "bg-green-600",
    shape: "diamond",
  },
  network_device: {
    label: "Redes / USB / IPs",
    color: "#0891B2",
    bgClass: "bg-cyan-50 text-cyan-700 border-cyan-200",
    dotClass: "bg-cyan-600",
    shape: "hexagon",
  },
};

type LayoutName = "cose" | "concentric" | "breadthfirst";

export const ConnectionsView: React.FC<ConnectionsViewProps> = ({
  activeCase,
  initialQuery,
  onClearInitialQuery,
  onSearchInExplorer,
  onOpenEmail,
  onOpenTimeline,
}) => {
  const [enabledTypes, setEnabledTypes] = useState<Record<ConnectionEntityType, boolean>>({
    user: true,
    email: true,
    file: true,
    domain: true,
    network_device: true,
  });
  const [excludeSystem, setExcludeSystem] = useState(true);
  const [searchQ, setSearchQ] = useState(initialQuery || "");
  const [centerNodeId, setCenterNodeId] = useState<string>("");
  const [depth, setDepth] = useState<1 | 2>(1);
  const [layoutName, setLayoutName] = useState<LayoutName>("cose");
  const [selectedEvidence, setSelectedEvidence] = useState<string>("all");
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);

  const [graphData, setGraphData] = useState<ConnectionsGraphResponse | null>(null);
  const [entities, setEntities] = useState<ConnectionNodeItem[]>([]);
  const [countsByType, setCountsByType] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [selectedNodeDetail, setSelectedNodeDetail] = useState<ConnectionNodeDetailResponse | null>(null);
  const [selectedEdgeDetail, setSelectedEdgeDetail] = useState<ConnectionEdgeDetailResponse | null>(null);
  const [inspectorLoading, setInspectorLoading] = useState(false);
  const [hoverTooltip, setHoverTooltip] = useState<string>("");

  const cyContainerRef = useRef<HTMLDivElement | null>(null);
  const cyInstanceRef = useRef<Core | null>(null);

  const activeTypesStr = useMemo(
    () =>
      (Object.keys(enabledTypes) as ConnectionEntityType[])
        .filter((t) => enabledTypes[t])
        .join(","),
    [enabledTypes],
  );

  // Sincronizar initialQuery al llegar desde Explorador o Visor de Correo
  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => setEvidences(d.evidences || [])).catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    if (initialQuery) {
      setSearchQ(initialQuery);
      setCenterNodeId("");
      onClearInitialQuery?.();
    }
  }, [initialQuery, onClearInitialQuery]);

  const loadEntities = useCallback(async () => {
    try {
      const res = await api.getConnectionsEntities(activeCase.case_id, {
        entity_types: activeTypesStr || "user,email,file,domain,network_device",
        exclude_system_accounts: excludeSystem,
        q: searchQ,
        limit: 120,
        evidence_id: selectedEvidence,
      });
      setEntities(res.entities);
      setCountsByType(res.counts_by_type);
    } catch {
      // Silencioso; el grafo mostrará error si falla
    }
  }, [activeCase.case_id, activeTypesStr, excludeSystem, searchQ, selectedEvidence]);

  const loadGraph = useCallback(async () => {
    if (!activeTypesStr) {
      setGraphData({ nodes: [], edges: [], stats: { total_nodes: 0, total_edges: 0, by_type: {} } });
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await api.getConnectionsGraph(activeCase.case_id, {
        entity_types: activeTypesStr,
        center_node_id: centerNodeId || undefined,
        depth,
        min_weight: 1,
        max_nodes: 120,
        exclude_system_accounts: excludeSystem,
        q: centerNodeId ? undefined : searchQ || undefined,
        evidence_id: selectedEvidence,
      });
      setGraphData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error cargando grafo de conexiones");
    } finally {
      setLoading(false);
    }
  }, [activeCase.case_id, activeTypesStr, centerNodeId, depth, excludeSystem, searchQ, selectedEvidence]);

  useEffect(() => {
    const t = setTimeout(() => {
      loadEntities();
      loadGraph();
    }, 150);
    return () => clearTimeout(t);
  }, [loadEntities, loadGraph]);

  const inspectNode = useCallback(
    async (nodeId: string) => {
      setInspectorLoading(true);
      setSelectedEdgeDetail(null);
      try {
        const res = await api.getConnectionNode(activeCase.case_id, nodeId, excludeSystem, 1, 50);
        setSelectedNodeDetail(res);
      } catch {
        setSelectedNodeDetail(null);
      } finally {
        setInspectorLoading(false);
      }
    },
    [activeCase.case_id, excludeSystem],
  );

  const inspectEdge = useCallback(
    async (edgeId: string) => {
      setInspectorLoading(true);
      setSelectedNodeDetail(null);
      try {
        const res = await api.getConnectionEdge(activeCase.case_id, edgeId, excludeSystem, 1, 50);
        setSelectedEdgeDetail(res);
      } catch {
        setSelectedEdgeDetail(null);
      } finally {
        setInspectorLoading(false);
      }
    },
    [activeCase.case_id, excludeSystem],
  );

  // Renderizar Cytoscape.js
  useEffect(() => {
    if (!cyContainerRef.current || !graphData) return;

    if (cyInstanceRef.current) {
      cyInstanceRef.current.destroy();
      cyInstanceRef.current = null;
    }

    const elements = [
      ...graphData.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.label.length > 22 ? `${n.label.slice(0, 19)}...` : n.label,
          fullLabel: n.label,
          type: n.type,
          degree: n.degree,
          color: ENTITY_META[n.type]?.color || "#6B7280",
          shape: ENTITY_META[n.type]?.shape || "ellipse",
          size: Math.min(54, Math.max(24, 22 + Math.sqrt(n.degree) * 6)),
        },
      })),
      ...graphData.edges.map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          relation_type: e.relation_type,
          weight: e.weight,
          edgeLabel: `${e.relation_type} (${e.weight})`,
          width: Math.min(6, Math.max(1.5, 1 + Math.log2(e.weight + 1) * 1.3)),
        },
      })),
    ];

    const layoutConfig: cytoscape.LayoutOptions =
      layoutName === "concentric"
        ? ({
            name: "concentric",
            minNodeSpacing: 55,
            avoidOverlap: true,
            padding: 40,
            animate: false,
            concentric: (node: cytoscape.NodeSingular) => Number(node.data("degree") || 1),
            levelWidth: () => 2,
          } as unknown as cytoscape.LayoutOptions)
        : layoutName === "breadthfirst"
          ? ({
              name: "breadthfirst",
              spacingFactor: 1.6,
              avoidOverlap: true,
              padding: 40,
              animate: false,
            } as cytoscape.LayoutOptions)
          : ({
              name: "cose",
              nodeRepulsion: 18000,
              idealEdgeLength: 140,
              edgeElasticity: 120,
              nodeOverlap: 32,
              componentSpacing: 100,
              padding: 40,
              randomize: false,
              animate: false,
            } as unknown as cytoscape.LayoutOptions);

    const cy = cytoscape({
      container: cyContainerRef.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            shape: "data(shape)" as unknown as cytoscape.Css.NodeShape,
            width: "data(size)",
            height: "data(size)",
            label: "data(label)",
            "font-size": 10,
            "font-weight": 600,
            "min-zoomed-font-size": 9,
            color: "#111827",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.88,
            "text-background-padding": "3px",
            "text-background-shape": "roundrectangle",
            "border-width": 2,
            "border-color": "#ffffff",
          },
        },
        {
          selector: 'node[type = "user"], node.highlighted, node:selected, node.hovered',
          style: {
            "min-zoomed-font-size": 0,
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 3,
            "border-color": "#1d4ed8",
          },
        },
        {
          selector: "edge",
          style: {
            width: "data(width)",
            "line-color": "#cbd5e1",
            "target-arrow-color": "#94a3b8",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.75,
            "curve-style": "bezier",
            "font-size": 9,
            "font-weight": 600,
            color: "#1e3a8a",
            label: "",
            "text-rotation": "autorotate",
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.92,
            "text-background-padding": "2px",
          },
        },
        {
          selector: "edge.highlighted, edge:selected, edge.hovered",
          style: {
            "line-color": "#1d4ed8",
            "target-arrow-color": "#1d4ed8",
            label: "data(edgeLabel)",
          },
        },
        {
          selector: ".dimmed",
          style: {
            opacity: 0.15,
          },
        },
        {
          selector: ".highlighted",
          style: {
            opacity: 1,
          },
        },
      ],
      layout: layoutConfig,
    });

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      const connectedEdges = node.connectedEdges();
      const neighborhood = node.neighborhood().add(node).add(connectedEdges);
      cy.elements().addClass("dimmed").removeClass("highlighted");
      neighborhood.removeClass("dimmed").addClass("highlighted");
      inspectNode(node.id());
    });

    cy.on("dbltap", "node", (evt) => {
      const nid = evt.target.id();
      setCenterNodeId(nid);
      inspectNode(nid);
    });

    cy.on("mouseover", "node", (evt) => {
      evt.target.addClass("hovered");
      setHoverTooltip(String(evt.target.data("fullLabel") || ""));
    });
    cy.on("mouseout", "node", (evt) => {
      evt.target.removeClass("hovered");
      setHoverTooltip("");
    });

    cy.on("tap", "edge", (evt) => {
      const edge = evt.target;
      cy.elements().removeClass("dimmed highlighted");
      edge.addClass("highlighted");
      inspectEdge(edge.id());
    });

    cy.on("mouseover", "edge", (evt) => evt.target.addClass("hovered"));
    cy.on("mouseout", "edge", (evt) => evt.target.removeClass("hovered"));

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        cy.elements().removeClass("dimmed highlighted");
      }
    });

    cyInstanceRef.current = cy;
    return () => {
      cy.destroy();
      cyInstanceRef.current = null;
    };
  }, [graphData, layoutName, inspectNode, inspectEdge]);

  const handleExportPng = () => {
    const cy = cyInstanceRef.current;
    if (!cy) return;
    const pngData = cy.png({ full: true, scale: 2, bg: "#ffffff" });
    const a = document.createElement("a");
    a.href = pngData;
    a.download = `PRAETOR_Conexiones_${activeCase.case_id}.png`;
    a.click();
  };

  const handleFit = () => {
    cyInstanceRef.current?.fit(undefined, 36);
  };

  const handleSelectEntityFromList = (ent: ConnectionNodeItem) => {
    setCenterNodeId(ent.id);
    inspectNode(ent.id);
  };

  return (
    <div className="h-[calc(100vh-140px)] flex gap-3 min-h-[540px]">
      {/* PANEL IZQUIERDO — Filtros y Entidades Clave (~260px) */}
      <aside className="w-[260px] shrink-0 bg-white border border-[#E5E7EB] rounded-lg flex flex-col overflow-hidden">
        <div className="p-3 border-b border-[#E5E7EB] space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold uppercase tracking-wider text-[#111827] flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-[#0B3DBA]" />
              Entidades y Capas
            </h2>
            {graphData && (
              <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-[#F3F4F6] text-[#4B5563]">
                {graphData.stats.total_nodes}N · {graphData.stats.total_edges}A
              </span>
            )}
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#9CA3AF] absolute left-2.5 top-2" />
            <input
              type="text"
              value={searchQ}
              onChange={(e) => setSearchQ(e.target.value)}
              placeholder="Buscar persona, correo, archivo..."
              className="w-full pl-8 pr-2.5 py-1.5 text-xs border border-[#D1D5DB] rounded focus:outline-none focus:border-[#0B3DBA]"
            />
          </div>

          <div className="space-y-1">
            {(Object.keys(ENTITY_META) as ConnectionEntityType[]).map((t) => {
              const meta = ENTITY_META[t];
              const active = enabledTypes[t];
              const count = countsByType[t] || 0;
              return (
                <button
                  key={t}
                  onClick={() => setEnabledTypes((prev) => ({ ...prev, [t]: !prev[t] }))}
                  className={`w-full flex items-center justify-between px-2 py-1 rounded text-xs border transition ${
                    active ? meta.bgClass : "bg-white text-[#9CA3AF] border-[#E5E7EB] opacity-60"
                  }`}
                >
                  <span className="flex items-center gap-2 truncate">
                    <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${meta.dotClass}`} />
                    <span className="truncate font-medium">{meta.label}</span>
                  </span>
                  <span className="text-[10px] font-semibold">{count}</span>
                </button>
              );
            })}
          </div>

          <label className="flex items-center gap-2 text-xs text-[#4B5563] pt-1 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={excludeSystem}
              onChange={(e) => setExcludeSystem(e.target.checked)}
              className="rounded border-[#D1D5DB] text-[#0B3DBA]"
            />
            <span>Ocultar cuentas de sistema</span>
          </label>
        </div>

        <div className="px-3 py-1.5 bg-[#F9FAFB] border-b border-[#E5E7EB] text-[10px] font-semibold uppercase tracking-wider text-[#6B7280]">
          Entidades Principales ({entities.length})
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-[#F3F4F6]">
          {entities.map((ent) => {
            const meta = ENTITY_META[ent.type];
            const isCenter = centerNodeId === ent.id;
            return (
              <button
                key={ent.id}
                onClick={() => handleSelectEntityFromList(ent)}
                className={`w-full text-left px-3 py-2 hover:bg-[#F9FAFB] transition flex items-center justify-between gap-2 ${
                  isCenter ? "bg-[#EFF6FF] border-l-2 border-[#0B3DBA]" : ""
                }`}
              >
                <div className="min-w-0 flex items-center gap-2">
                  <span className={`w-2 h-2 rounded-full shrink-0 ${meta?.dotClass || "bg-gray-400"}`} />
                  <span className="text-xs font-medium text-[#111827] truncate" title={ent.label}>
                    {ent.label}
                  </span>
                </div>
                <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-[#F3F4F6] text-[#4B5563] shrink-0">
                  {ent.degree}
                </span>
              </button>
            );
          })}
          {entities.length === 0 && (
            <div className="p-4 text-xs text-center text-[#6B7280]">Sin entidades con los filtros actuales.</div>
          )}
        </div>
      </aside>

      {/* PANEL CENTRAL — Lienzo Interactivo del Grafo (Cytoscape.js) */}
      <section className="flex-1 bg-white border border-[#E5E7EB] rounded-lg flex flex-col overflow-hidden min-w-0">
        <div className="px-3 py-2 border-b border-[#E5E7EB] bg-[#F9FAFB] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={selectedEvidence}
              onChange={(e) => { setSelectedEvidence(e.target.value); setCenterNodeId(""); }}
              className="text-xs border border-blue-200 rounded px-2 py-1 bg-[#EFF6FF] text-[#0B3DBA] font-medium max-w-[230px]"
              title="Filtrar grafo por evidencia"
            >
              <option value="all">Todas las evidencias</option>
              {evidences.map((ev) => (
                <option key={ev.evidence_id} value={ev.evidence_id}>
                  [{ev.os_family === "macos" ? "macOS" : ev.os_family === "windows" ? "Windows" : ev.os_family}] {ev.filename} ({ev.evidence_id})
                </option>
              ))}
            </select>
            <select
              value={layoutName}
              onChange={(e) => setLayoutName(e.target.value as LayoutName)}
              className="text-xs border border-[#D1D5DB] rounded px-2 py-1 bg-white text-[#111827]"
              title="Algoritmo de diseño"
            >
              <option value="cose">Orgánico (Fuerza)</option>
              <option value="concentric">Concéntrico</option>
              <option value="breadthfirst">Jerárquico</option>
            </select>

            <select
              value={depth}
              onChange={(e) => setDepth(Number(e.target.value) as 1 | 2)}
              className="text-xs border border-[#D1D5DB] rounded px-2 py-1 bg-white text-[#111827]"
              title="Profundidad al centrar"
            >
              <option value={1}>1 salto</option>
              <option value={2}>2 saltos</option>
            </select>

            <button
              onClick={handleFit}
              className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded border border-[#D1D5DB] bg-white hover:bg-[#F3F4F6] text-[#374151]"
            >
              <Maximize2 className="w-3.5 h-3.5" />
              Ajustar a pantalla
            </button>

            {centerNodeId && (
              <button
                onClick={() => setCenterNodeId("")}
                className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded border border-blue-200 bg-[#EFF6FF] hover:bg-blue-100 text-[#0B3DBA] font-medium"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Vista global (Quitar foco)
              </button>
            )}
          </div>

          <button
            onClick={handleExportPng}
            className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold rounded bg-[#0B3DBA] hover:bg-[#092E8E] text-white shadow-sm"
          >
            <Download className="w-3.5 h-3.5" />
            Exportar PNG
          </button>
        </div>

        <div className="relative flex-1 bg-white">
          {loading && (
            <div className="absolute inset-0 bg-white/75 z-10 flex items-center justify-center text-xs font-medium text-[#4B5563]">
              Construyendo grafo forense de conexiones...
            </div>
          )}
          {error && (
            <div className="m-4 p-3 rounded border border-red-200 bg-red-50 text-xs text-red-700">{error}</div>
          )}
          {hoverTooltip && (
            <div className="absolute bottom-3 left-3 z-10 px-2.5 py-1 rounded bg-[#111827]/90 text-white text-[11px] font-medium pointer-events-none max-w-md truncate shadow">
              {hoverTooltip}
            </div>
          )}
          <div ref={cyContainerRef} className="w-full h-full" />
        </div>
      </section>

      {/* PANEL DERECHO — Inspector de Conexiones (~360px) */}
      <aside className="w-[360px] shrink-0 bg-white border border-[#E5E7EB] rounded-lg flex flex-col overflow-hidden">
        <div className="px-3 py-2.5 border-b border-[#E5E7EB] bg-[#F9FAFB] flex items-center justify-between">
          <h3 className="text-xs font-bold uppercase tracking-wider text-[#111827]">Inspector de Conexiones</h3>
          {inspectorLoading && <span className="text-[10px] text-[#0B3DBA]">Cargando...</span>}
        </div>

        <div className="flex-1 overflow-y-auto p-3 space-y-4">
          {!selectedNodeDetail && !selectedEdgeDetail && (
            <div className="text-xs text-[#6B7280] py-10 text-center space-y-1">
              <p className="font-medium text-[#374151]">Selecciona un nodo o una relación</p>
              <p>Haz clic en cualquier entidad del grafo o lista para auditar sus conexiones y evidencias.</p>
              <p className="text-[11px] text-[#9CA3AF]">Doble clic en un nodo para centrar el grafo en él.</p>
            </div>
          )}

          {selectedNodeDetail && (
            <>
              <div className="space-y-2 border-b border-[#E5E7EB] pb-3">
                <span
                  className={`inline-block text-[10px] font-semibold px-2 py-0.5 rounded border ${
                    ENTITY_META[selectedNodeDetail.node.type]?.bgClass || "bg-gray-100 text-gray-700"
                  }`}
                >
                  {ENTITY_META[selectedNodeDetail.node.type]?.label || selectedNodeDetail.node.type}
                </span>
                <div className="text-sm font-bold text-[#111827] break-all">{selectedNodeDetail.node.label}</div>
                <div className="text-xs text-[#6B7280]">
                  {selectedNodeDetail.node.degree} conexiones · {selectedNodeDetail.node.total_artifacts} artefactos de respaldo
                </div>

                <div className="flex flex-wrap gap-1.5 pt-1">
                  <button
                    onClick={() => setCenterNodeId(selectedNodeDetail.node.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded bg-[#EFF6FF] text-[#0B3DBA] border border-blue-200 font-medium hover:bg-blue-100"
                  >
                    <Crosshair className="w-3.5 h-3.5" />
                    Centrar grafo aquí
                  </button>
                  {onSearchInExplorer && (
                    <button
                      onClick={() => onSearchInExplorer(selectedNodeDetail.node.label)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded bg-[#F3F4F6] text-[#111827] border border-[#E5E7EB] hover:bg-gray-200"
                    >
                      <SearchCode className="w-3.5 h-3.5" />
                      Buscar en Artefactos
                    </button>
                  )}
                </div>
              </div>

              <div className="space-y-2">
                <h4 className="text-[11px] font-bold uppercase tracking-wider text-[#6B7280]">Conexiones Directas</h4>
                {Object.entries(selectedNodeDetail.neighbors_by_relation).map(([rel, list]) => (
                  <div key={rel} className="space-y-1">
                    <div className="text-[11px] font-semibold text-[#374151]">{rel}</div>
                    <div className="space-y-1">
                      {list.slice(0, 15).map((nb) => (
                        <button
                          key={`${rel}-${nb.id}`}
                          onClick={() => inspectNode(nb.id)}
                          className="w-full text-left px-2 py-1 rounded border border-[#E5E7EB] hover:bg-[#F9FAFB] flex items-center justify-between gap-2 text-xs"
                        >
                          <span className="flex items-center gap-1.5 min-w-0">
                            <span
                              className={`w-2 h-2 rounded-full shrink-0 ${
                                ENTITY_META[nb.type]?.dotClass || "bg-gray-400"
                              }`}
                            />
                            <span className="truncate text-[#111827]">{nb.label}</span>
                          </span>
                          <span className="text-[10px] font-semibold text-[#6B7280] shrink-0">×{nb.weight}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>

              <div className="space-y-2 border-t border-[#E5E7EB] pt-3">
                <h4 className="text-[11px] font-bold uppercase tracking-wider text-[#6B7280]">
                  Evidencias de Respaldo ({selectedNodeDetail.total_evidences})
                </h4>
                <div className="space-y-1.5">
                  {selectedNodeDetail.evidences.map((ev) => (
                    <div key={ev.id} className="p-2 rounded border border-[#E5E7EB] bg-[#F9FAFB] text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2 text-[10px] text-[#6B7280]">
                        <span className="font-semibold text-[#374151]">{ev.artifact_type}</span>
                        <span>{ev.timestamp_madrid || "Sin fecha"}</span>
                      </div>
                      <div className="text-[#111827] line-clamp-2 break-words">{ev.summary}</div>
                      {ev.logical_path && (
                        <div className="text-[10px] font-mono text-[#6B7280] truncate" title={ev.logical_path}>
                          {ev.logical_path}
                        </div>
                      )}
                      <div className="flex items-center gap-2 pt-0.5">
                        {ev.email_id != null && onOpenEmail && (
                          <button
                            onClick={onOpenEmail}
                            className="inline-flex items-center gap-1 text-[10px] font-medium text-[#0B3DBA] hover:underline"
                          >
                            <Mail className="w-3 h-3" />
                            Visor de Correo
                          </button>
                        )}
                        {ev.timestamp_utc && onOpenTimeline && (
                          <button
                            onClick={() => onOpenTimeline(ev.id)}
                            className="inline-flex items-center gap-1 text-[10px] font-medium text-[#374151] hover:underline"
                          >
                            <Clock className="w-3 h-3" />
                            Línea de Tiempo (±10 min)
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {selectedEdgeDetail && (
            <>
              <div className="space-y-2 border-b border-[#E5E7EB] pb-3">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-[#0B3DBA]">
                  Relación Forense ({selectedEdgeDetail.edge.relation_type})
                </div>
                <div className="text-xs font-semibold text-[#111827] break-all">
                  {selectedEdgeDetail.edge.source.label} → {selectedEdgeDetail.edge.target.label}
                </div>
                <div className="text-xs text-[#6B7280]">
                  Peso: {selectedEdgeDetail.edge.weight} ocurrencias · {selectedEdgeDetail.total_evidences} evidencias
                </div>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-[11px] font-bold uppercase tracking-wider text-[#6B7280]">
                  Evidencias de Respaldo ({selectedEdgeDetail.total_evidences})
                </h4>
                {selectedEdgeDetail.evidences.map((ev) => (
                  <div key={ev.id} className="p-2 rounded border border-[#E5E7EB] bg-[#F9FAFB] text-xs space-y-1">
                    <div className="flex items-center justify-between gap-2 text-[10px] text-[#6B7280]">
                      <span className="font-semibold text-[#374151]">{ev.artifact_type}</span>
                      <span>{ev.timestamp_madrid || "Sin fecha"}</span>
                    </div>
                    <div className="text-[#111827] line-clamp-2 break-words">{ev.summary}</div>
                    <div className="flex items-center gap-2 pt-0.5">
                      {ev.email_id != null && onOpenEmail && (
                        <button
                          onClick={onOpenEmail}
                          className="inline-flex items-center gap-1 text-[10px] font-medium text-[#0B3DBA] hover:underline"
                        >
                          <ExternalLink className="w-3 h-3" />
                          Visor de Correo
                        </button>
                      )}
                      {ev.timestamp_utc && onOpenTimeline && (
                        <button
                          onClick={() => onOpenTimeline(ev.id)}
                          className="inline-flex items-center gap-1 text-[10px] font-medium text-[#374151] hover:underline"
                        >
                          <Clock className="w-3 h-3" />
                          Línea de Tiempo (±10 min)
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </aside>
    </div>
  );
};
