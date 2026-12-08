import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bookmark,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  FolderTree,
  Mail,
  Network,
  PanelRightClose,
  PanelRightOpen,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api, ArtifactDetailResponse, ArtifactTreeResponse, CaseItem, DashboardEvidenceItem } from "../api/client";

function formatMadrid(utcStr: string): string {
  if (!utcStr || utcStr === "N/D") return "N/D";
  try {
    return new Date(utcStr).toLocaleString("es-ES", { timeZone: "Europe/Madrid", dateStyle: "short", timeStyle: "medium" });
  } catch {
    return utcStr;
  }
}

interface ExplorerViewProps {
  activeCase: CaseItem;
  onOpenEmail?: () => void;
  initialQuery?: string;
  initialCategory?: string;
  initialHighSev?: boolean;
  onClearInitialQuery?: () => void;
  onOpenTimeline?: (artifactId: number) => void;
  onOpenConnections?: (query: string) => void;
}

export const ExplorerView: React.FC<ExplorerViewProps> = ({ activeCase, initialQuery, initialCategory, initialHighSev, onClearInitialQuery, onOpenEmail, onOpenTimeline, onOpenConnections }) => {
  const [tree, setTree] = useState<ArtifactTreeResponse | null>(null);
  const [loadError, setLoadError] = useState("");
  const [retryTick, setRetryTick] = useState(0);
  const [hideEmpty, setHideEmpty] = useState(true);
  const [expandedCats, setExpandedCats] = useState<Record<string, boolean>>({});

  const [selectedCategory, setSelectedCategory] = useState(initialCategory || "");
  const [selectedSubtype, setSelectedSubtype] = useState("");
  const [bookmarkedOnly, setBookmarkedOnly] = useState(false);
  const [highSevOnly, setHighSevOnly] = useState(Boolean(initialHighSev));

  const [q, setQ] = useState(initialQuery || "");

  useEffect(() => {
    if (initialQuery || initialCategory || initialHighSev) {
      if (initialQuery) setQ(initialQuery);
      if (initialCategory) { setSelectedCategory(initialCategory); setSelectedSubtype(""); }
      if (initialHighSev) setHighSevOnly(true);
      onClearInitialQuery?.();
    }
  }, [initialQuery, initialCategory, initialHighSev, onClearInitialQuery]);
  const [severity, setSeverity] = useState("ALL");
  const [hideNoise, setHideNoise] = useState(false);
  const [selectedEvidence, setSelectedEvidence] = useState("all");
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);
  const [sortBy, setSortBy] = useState("timestamp");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(1);
  const limit = 50;

  const [items, setItems] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<ArtifactDetailResponse | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [rawOpen, setRawOpen] = useState(false);
  const [copied, setCopied] = useState("");
  const [exportErr, setExportErr] = useState("");

  const loadTree = async () => {
    const res = await api.getArtifactsTree(activeCase.case_id, hideNoise, selectedEvidence);
    setTree(res);
  };

  const loadRows = async () => {
    const res = await api.queryArtifacts(activeCase.case_id, {
      q,
      category: selectedCategory,
      artifact_type: selectedSubtype,
      severity,
      bookmarked_only: bookmarkedOnly,
      high_severity_only: highSevOnly,
      hide_system_noise: hideNoise,
      evidence_id: selectedEvidence,
      sort_by: sortBy,
      sort_dir: sortDir,
      page,
      limit,
    });
    setItems(res.items);
    setTotal(res.total);
    if (res.items.length > 0 && !res.items.some((i) => i.id === selectedId)) {
      setSelectedId(res.items[0].id);
    } else if (res.items.length === 0) {
      setSelectedId(null);
      setDetail(null);
    }
  };

  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => setEvidences(d.evidences || [])).catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    loadTree().catch(() => {});
  }, [activeCase.case_id, hideNoise, selectedEvidence, retryTick]);

  useEffect(() => {
    loadRows().catch(() => {});
  }, [activeCase.case_id, selectedCategory, selectedSubtype, bookmarkedOnly, highSevOnly, q, severity, hideNoise, selectedEvidence, sortBy, sortDir, page]);

  useEffect(() => {
    if (selectedId == null) {
      setDetail(null);
      return;
    }
    api.getArtifactDetail(activeCase.case_id, selectedId).then(setDetail).catch(() => setDetail(null));
  }, [activeCase.case_id, selectedId]);

  const handleSort = (col: string) => {
    if (sortBy === col) setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setSortBy(col);
      setSortDir("desc");
    }
    setPage(1);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (items.length === 0) return;
    const idx = items.findIndex((x) => x.id === selectedId);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = items[Math.min(items.length - 1, idx + 1)];
      if (next) setSelectedId(next.id);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      const prev = items[Math.max(0, idx - 1)];
      if (prev) setSelectedId(prev.id);
    }
  };

  const toggleBookmark = async (id: number) => {
    await api.toggleEmailBookmark(activeCase.case_id, id);
    setItems((prev) => prev.map((it) => (it.id === id ? { ...it, is_bookmarked: !it.is_bookmarked } : it)));
    if (detail && detail.id === id) setDetail({ ...detail, is_bookmarked: !detail.is_bookmarked });
    loadTree().catch(() => {});
  };

  const copyVal = (k: string, v: string) => {
    navigator.clipboard.writeText(v);
    setCopied(k);
    setTimeout(() => setCopied(""), 1500);
  };


  const handleExportCsv = async () => {
    setExportErr("");
    try {
      const res = await fetch(exportUrl);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `PRAETOR_artefactos_${activeCase.case_id}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setExportErr(`Error al exportar CSV: ${e}`);
    }
  };

  const exportUrl = `/api/cases/${activeCase.case_id}/artifacts/export-csv?${new URLSearchParams({
    ...(selectedCategory ? { category: selectedCategory } : {}),
    ...(selectedSubtype ? { artifact_type: selectedSubtype } : {}),
    ...(q ? { q } : {}),
    ...(severity !== "ALL" ? { severity } : {}),
    hide_system_noise: String(hideNoise),
  })}`;

  const totalPages = Math.max(1, Math.ceil(total / limit));
  const startIdx = total === 0 ? 0 : (page - 1) * limit + 1;
  const endIdx = Math.min(total, page * limit);

  if (loadError) {
    return (
      <div className="p-4 rounded-lg border border-red-200 bg-red-50 text-xs text-red-800 flex items-center justify-between gap-4">
        <span>No se pudo cargar el Explorador de Artefactos: {loadError}</span>
        <button
          onClick={() => setRetryTick((t) => t + 1)}
          className="px-3 py-1.5 rounded bg-white border border-red-300 text-red-800 font-semibold hover:bg-red-100 shrink-0"
        >
          Reintentar
        </button>
      </div>
    );
  }

  return (
    <div
      tabIndex={0}
      onKeyDown={handleKeyDown}
      className="h-[calc(100vh-145px)] min-h-[540px] bg-white border border-[#E5E7EB] rounded-lg flex overflow-hidden outline-none"
    >
      {/* Panel Izquierdo: Árbol Jerárquico */}
      <aside className="w-64 shrink-0 border-r border-[#E5E7EB] bg-[#F9FAFB] flex flex-col">
        <div className="px-3 py-2.5 border-b border-[#E5E7EB] flex items-center justify-between">
          <span className="text-[11px] font-bold tracking-wider text-[#111827] flex items-center gap-1.5">
            <FolderTree className="w-3.5 h-3.5 text-[#0B3DBA]" /> ARTEFACTOS
          </span>
          <label className="flex items-center gap-1 text-[10px] text-[#6B7280] cursor-pointer">
            <input type="checkbox" checked={hideEmpty} onChange={(e) => setHideEmpty(e.target.checked)} className="accent-[#0B3DBA]" />
            Ocultar vacíos
          </label>
        </div>

        <div className="flex-1 overflow-y-auto p-2 space-y-3">
          <div className="space-y-0.5">
            <button
              onClick={() => { setSelectedCategory(""); setSelectedSubtype(""); setBookmarkedOnly(false); setHighSevOnly(false); setPage(1); }}
              className={`w-full flex items-center justify-between px-2 py-1.5 rounded text-xs ${
                !selectedCategory && !bookmarkedOnly && !highSevOnly ? "bg-[#EFF6FF] text-[#0B3DBA] font-semibold" : "text-[#374151] hover:bg-white"
              }`}
            >
              <span>Todos los artefactos</span>
              <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-[#E5E7EB] text-[#374151]">{(tree?.total ?? 0).toLocaleString()}</span>
            </button>
            <button
              onClick={() => { setSelectedCategory(""); setSelectedSubtype(""); setBookmarkedOnly(false); setHighSevOnly(true); setPage(1); }}
              className={`w-full flex items-center justify-between px-2 py-1.5 rounded text-xs ${
                highSevOnly ? "bg-amber-50 text-amber-800 font-semibold" : "text-[#374151] hover:bg-white"
              }`}
            >
              <span className="flex items-center gap-1.5"><ShieldAlert className="w-3.5 h-3.5 text-amber-600" /> Alertas (Alta / Media)</span>
              <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono ${(tree?.quick_filters.high_severity ?? 0) > 0 ? "bg-amber-100 text-amber-800" : "bg-[#E5E7EB] text-[#374151]"}`}>
                {(tree?.quick_filters.high_severity ?? 0).toLocaleString()}
              </span>
            </button>
            <button
              onClick={() => { setSelectedCategory(""); setSelectedSubtype(""); setHighSevOnly(false); setBookmarkedOnly(true); setPage(1); }}
              className={`w-full flex items-center justify-between px-2 py-1.5 rounded text-xs ${
                bookmarkedOnly ? "bg-[#EFF6FF] text-[#0B3DBA] font-semibold" : "text-[#374151] hover:bg-white"
              }`}
            >
              <span className="flex items-center gap-1.5"><Bookmark className="w-3.5 h-3.5 text-[#0B3DBA]" /> Marcados por Perito</span>
              <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-blue-100 text-[#0B3DBA]">
                {(tree?.quick_filters.bookmarked ?? 0).toLocaleString()}
              </span>
            </button>
          </div>

          <div className="space-y-1 pt-1 border-t border-[#E5E7EB]">
            {tree?.categories
              .filter((c) => !hideEmpty || c.count > 0)
              .map((cat) => {
                const isOpen = expandedCats[cat.key] ?? (selectedCategory === cat.name);
                const activeCat = selectedCategory === cat.name && !selectedSubtype;
                return (
                  <div key={cat.key} className="space-y-0.5">
                    <div className="flex items-center">
                      <button
                        onClick={() => setExpandedCats((p) => ({ ...p, [cat.key]: !isOpen }))}
                        className="p-1 text-[#6B7280] hover:text-[#111827]"
                      >
                        {isOpen ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                      </button>
                      <button
                        onClick={() => {
                          setSelectedCategory(cat.name);
                          setSelectedSubtype("");
                          setBookmarkedOnly(false);
                          setHighSevOnly(false);
                          setExpandedCats((p) => ({ ...p, [cat.key]: true }));
                          setPage(1);
                        }}
                        className={`flex-1 flex items-center justify-between px-1.5 py-1 rounded text-[11px] text-left ${
                          activeCat ? "bg-[#EFF6FF] text-[#0B3DBA] font-semibold" : "text-[#1F2937] hover:bg-white"
                        }`}
                      >
                        <span className="truncate">{cat.name}</span>
                        <span className="text-[10px] font-mono text-[#6B7280] ml-1">{cat.count.toLocaleString()}</span>
                      </button>
                    </div>
                    {isOpen && cat.subtypes.length > 0 && (
                      <div className="pl-5 space-y-0.5">
                        {cat.subtypes.map((sub) => (
                          <button
                            key={sub.key}
                            onClick={() => {
                              setSelectedCategory(cat.name);
                              setSelectedSubtype(sub.name);
                              setBookmarkedOnly(false);
                              setHighSevOnly(false);
                              setPage(1);
                            }}
                            className={`w-full flex items-center justify-between px-2 py-1 rounded text-[11px] ${
                              selectedCategory === cat.name && selectedSubtype === sub.name
                                ? "bg-[#EFF6FF] text-[#0B3DBA] font-semibold"
                                : "text-[#4B5563] hover:bg-white"
                            }`}
                          >
                            <span className="truncate">{sub.name}</span>
                            <span className="text-[10px] font-mono text-[#6B7280]">{sub.count.toLocaleString()}</span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
          </div>
        </div>
      </aside>

      {/* Panel Central: Tabla Forense */}
      <section className="flex-1 flex flex-col min-w-0 bg-white">
        <div className="px-3 py-2 border-b border-[#E5E7EB] flex flex-wrap items-center gap-2 text-xs">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-[#9CA3AF] absolute left-2.5 top-2" />
            <input
              value={q}
              onChange={(e) => { setQ(e.target.value); setPage(1); }}
              placeholder="Buscar rutas, usuarios, URLs, correos, hashes..."
              className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#F9FAFB] border border-[#E5E7EB] rounded"
            />
          </div>
          <select
            value={selectedEvidence}
            onChange={(e) => {
              setSelectedEvidence(e.target.value);
              setSelectedCategory("");
              setSelectedSubtype("");
              setPage(1);
            }}
            className="px-2 py-1.5 rounded bg-[#EFF6FF] border border-blue-200 text-xs font-medium text-[#0B3DBA] max-w-[260px]"
            title="Filtrar por evidencia"
          >
            <option value="all">Todas las evidencias</option>
            {evidences.map((evItem) => {
              const osTag = evItem.os_family === "macos" ? "macOS" : evItem.os_family === "windows" ? "Windows" : evItem.os_family === "linux" ? "Linux" : evItem.os_family;
              return (
                <option key={evItem.evidence_id} value={evItem.evidence_id}>
                  [{osTag}] {evItem.filename} ({evItem.evidence_id})
                </option>
              );
            })}
          </select>
          <select
            value={severity}
            onChange={(e) => { setSeverity(e.target.value); setPage(1); }}
            className="px-2 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] text-xs text-[#374151]"
          >
            <option value="ALL">Sev: Todas</option>
            <option value="HIGH">Alta</option>
            <option value="MEDIUM">Media</option>
            <option value="INFO">Info</option>
          </select>
          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] text-[11px] text-[#374151] cursor-pointer">
            <input type="checkbox" checked={hideNoise} onChange={(e) => { setHideNoise(e.target.checked); setPage(1); }} className="accent-[#0B3DBA]" />
            Ocultar ruido sistema
          </label>
          <button type="button" onClick={handleExportCsv} className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#F9FAFB] hover:bg-[#F3F4F6] border border-[#E5E7EB] text-[11px] font-medium">
            <Download className="w-3.5 h-3.5" /> Exportar CSV
          </button>
          <button
            onClick={() => setInspectorOpen((v) => !v)}
            className="p-1.5 rounded border border-[#E5E7EB] text-[#6B7280] hover:text-[#111827]"
            title={inspectorOpen ? "Ocultar Inspector" : "Mostrar Inspector"}
          >
            {inspectorOpen ? <PanelRightClose className="w-3.5 h-3.5" /> : <PanelRightOpen className="w-3.5 h-3.5" />}
          </button>
        </div>

        <div className="flex-1 overflow-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[#F9FAFB] sticky top-0 border-b border-[#E5E7EB] text-[11px] text-[#6B7280]">
              <tr>
                <th onClick={() => handleSort("timestamp")} className="px-3 py-2 cursor-pointer hover:text-[#111827] whitespace-nowrap">Fecha (España)</th>
                <th onClick={() => handleSort("artifact_type")} className="px-3 py-2 cursor-pointer hover:text-[#111827] whitespace-nowrap">Sub-artefacto</th>
                <th onClick={() => handleSort("severity")} className="px-2 py-2 cursor-pointer hover:text-[#111827]">Sev.</th>
                <th className="px-3 py-2">Ruta / Origen</th>
                <th className="px-3 py-2">Resumen</th>
                <th className="px-2 py-2 text-center">Acción</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F3F4F6]">
              {items.map((it) => {
                const active = it.id === selectedId;
                return (
                  <tr
                    key={it.id}
                    onClick={() => { setSelectedId(it.id); setInspectorOpen(true); }}
                    className={`cursor-pointer transition-colors ${active ? "bg-[#EFF6FF] border-l-2 border-l-[#0B3DBA]" : "hover:bg-[#F9FAFB]"}`}
                  >
                    <td className="px-3 py-1.5 font-mono text-[11px] text-[#4B5563] whitespace-nowrap" title={it.timestamp_utc}>
                      {formatMadrid(it.timestamp_utc)}
                    </td>
                    <td className="px-3 py-1.5 whitespace-nowrap">
                      <span className="px-1.5 py-0.5 rounded bg-[#F3F4F6] text-[#111827] text-[10px] font-medium">{it.artifact_type}</span>
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                        it.severity === "high" || it.severity === "critical" ? "bg-rose-100 text-rose-700" :
                        it.severity === "medium" ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-600"
                      }`}>
                        {it.severity}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[11px] text-[#4B5563] max-w-[200px] truncate" title={it.logical_path}>
                      {it.logical_path || "N/D"}
                    </td>
                    <td className="px-3 py-1.5 text-[#111827] max-w-[320px] truncate" title={it.summary}>
                      {it.summary}
                    </td>
                    <td className="px-2 py-1.5 text-center" onClick={(e) => { e.stopPropagation(); toggleBookmark(it.id); }}>
                      <Bookmark className={`w-3.5 h-3.5 inline ${it.is_bookmarked ? "text-[#0B3DBA] fill-[#0B3DBA]" : "text-[#9CA3AF] hover:text-[#0B3DBA]"}`} />
                    </td>
                  </tr>
                );
              })}
              {items.length === 0 && (
                <tr><td colSpan={6} className="p-8 text-center text-xs text-[#6B7280]">Sin artefactos que coincidan con los filtros seleccionados.</td></tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="px-3 py-2 border-t border-[#E5E7EB] bg-[#F9FAFB] flex items-center justify-between text-[11px] text-[#6B7280]">
          <span>Mostrando {startIdx.toLocaleString()}–{endIdx.toLocaleString()} de {total.toLocaleString()} registros</span>
          <div className="flex items-center gap-1.5">
            <button disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="px-2 py-0.5 rounded border border-[#E5E7EB] bg-white disabled:opacity-40">Anterior</button>
            <span className="font-mono">Pág. {page} / {totalPages}</span>
            <button disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="px-2 py-0.5 rounded border border-[#E5E7EB] bg-white disabled:opacity-40">Siguiente</button>
          </div>
        </div>
      </section>

      {/* Panel Derecho: Inspector de Detalles */}
      {inspectorOpen && (
        <aside className="w-96 shrink-0 border-l border-[#E5E7EB] bg-white flex flex-col">
          {!detail ? (
            <div className="flex-1 flex items-center justify-center p-6 text-center text-xs text-[#6B7280]">
              Selecciona un artefacto de la tabla para inspeccionar sus metadatos forenses.
            </div>
          ) : (
            <div className="flex-1 overflow-y-auto p-4 space-y-4">
              <div className="space-y-2 border-b border-[#E5E7EB] pb-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold text-[#0B3DBA]">{detail.category} / {detail.artifact_type}</span>
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                    detail.severity === "high" || detail.severity === "critical" ? "bg-rose-100 text-rose-700" :
                    detail.severity === "medium" ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-600"
                  }`}>{detail.severity}</span>
                </div>
                <button
                  onClick={() => toggleBookmark(detail.id)}
                  className={`w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold border ${
                    detail.is_bookmarked ? "bg-[#0B3DBA] text-white border-[#0B3DBA]" : "bg-[#F9FAFB] text-[#111827] border-[#E5E7EB] hover:bg-[#F3F4F6]"
                  }`}
                >
                  <Bookmark className="w-3.5 h-3.5" />
                  {detail.is_bookmarked ? "Marcado para Informe" : "Marcar para Informe"}
                </button>
              </div>

              <div className="space-y-1.5 text-xs bg-[#F9FAFB] border border-[#E5E7EB] rounded p-2.5">
                <div><strong>Fecha Local (Madrid):</strong> <span className="font-mono">{detail.timestamp_madrid}</span></div>
                <div><strong>Fecha UTC:</strong> <span className="font-mono">{detail.timestamp_utc}</span></div>
                <div><strong>Módulo Fuente:</strong> <span className="font-mono">{detail.module}</span></div>
                <div className="break-all">
                  <strong>Ruta en Evidencia:</strong> <span className="font-mono text-[11px]">{detail.logical_path || "N/D"}</span>
                  {detail.logical_path && (
                    <button onClick={() => copyVal("path", detail.logical_path)} className="ml-1.5 text-[#0B3DBA] hover:underline text-[10px]">
                      {copied === "path" ? "Copiado" : "Copiar"}
                    </button>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap gap-1.5 text-[11px]">
                {detail.email_id != null && onOpenEmail && (
                  <button onClick={onOpenEmail} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#EFF6FF] text-[#0B3DBA] border border-blue-200 font-medium">
                    <Mail className="w-3 h-3" /> Abrir en Visor de Correo
                  </button>
                )}
                {detail.timestamp_utc && detail.timestamp_utc !== "N/D" && !detail.timestamp_utc.startsWith("1970") && !detail.timestamp_utc.startsWith("2001") && onOpenTimeline && (
                  <button onClick={() => onOpenTimeline(detail.id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#F3F4F6] text-[#111827] border border-[#E5E7EB]">
                    <Clock className="w-3 h-3" /> Contexto Temporal (±10 min)
                  </button>
                )}
                {onOpenConnections && (
                  <button onClick={() => {
                    const target = detail.fields.find((f) => f.key.toLowerCase() === "user" || f.key.toLowerCase() === "name")?.value || detail.logical_path.split("/").pop() || "";
                    onOpenConnections(target);
                  }} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#F3F4F6] text-[#111827] border border-[#E5E7EB] hover:bg-gray-200">
                    <Network className="w-3 h-3" /> Ver en Conexiones
                  </button>
                )}
                <button
                  onClick={() => copyVal("ficha", detail.fields.map((f) => `${f.key}: ${f.value}`).join("\n"))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#F3F4F6] text-[#111827] border border-[#E5E7EB]"
                >
                  <Copy className="w-3 h-3" /> {copied === "ficha" ? "Ficha copiada" : "Copiar Ficha"}
                </button>
              </div>

              {detail.fields.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[11px] font-semibold text-[#111827]">Propiedades Forenses</div>
                  <div className="border border-[#E5E7EB] rounded divide-y divide-[#F3F4F6] text-[11px]">
                    {detail.fields.map((f, i) => (
                      <div key={i} className="p-2 grid grid-cols-3 gap-2">
                        <span className="font-semibold text-[#4B5563] break-words">{f.key}</span>
                        <span className="col-span-2 font-mono text-[#111827] break-words">{f.value}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="border border-[#E5E7EB] rounded">
                <button
                  onClick={() => setRawOpen((v) => !v)}
                  className="w-full px-3 py-2 flex items-center justify-between text-[11px] font-semibold text-[#374151] bg-[#F9FAFB]"
                >
                  <span>Datos Crudos (Raw)</span>
                  {rawOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                </button>
                {rawOpen && (
                  <pre className="p-2.5 max-h-48 overflow-auto font-mono text-[10px] bg-[#111827] text-slate-200 whitespace-pre-wrap break-all">
                    {detail.raw_content}
                  </pre>
                )}
              </div>
            </div>
          )}
        </aside>
      )}
    </div>
  );
};
