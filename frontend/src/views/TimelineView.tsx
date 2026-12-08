import React, { useEffect, useState } from "react";
import { Anchor, Bookmark, ChevronDown, ChevronRight, Copy, Download, Mail, PanelRightClose, PanelRightOpen, RotateCcw, Search, X } from "lucide-react";
import { api, DashboardEvidenceItem, ArtifactDetailResponse, CaseItem, TimelineDensityResponse, TimelineEventItem } from "../api/client";

const CATEGORIES = [
  "",
  "Archivos Eliminados",
  "Dispositivos USB y Almacenamiento",
  "Navegación Web y Descargas",
  "Correo y Comunicaciones",
  "Ejecución, Comandos y Persistencia",
  "Documentos y Actividad de Usuario",
  "Logs, Red y Seguridad",
  "Información del Sistema y Cuentas",
  "Sistema de Archivos y Eventos",
  "Memoria RAM y Móviles",
];

interface TimelineViewProps {
  activeCase: CaseItem;
  initialAnchorId?: number | null;
  onClearInitialAnchor?: () => void;
  onOpenEmail?: () => void;
}

export const TimelineView: React.FC<TimelineViewProps> = ({ activeCase, initialAnchorId, onClearInitialAnchor, onOpenEmail }) => {
  const [density, setDensity] = useState<TimelineDensityResponse | null>(null);
  const [items, setItems] = useState<TimelineEventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [anchorObj, setAnchorObj] = useState<any>(null);

  const [anchorId, setAnchorId] = useState<number | null>(initialAnchorId ?? null);
  const [windowMinutes, setWindowMinutes] = useState(10);
  const [startUtc, setStartUtc] = useState("");
  const [endUtc, setEndUtc] = useState("");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("ALL");
  const [hideNoise, setHideNoise] = useState(true);
  const [selectedEvidence, setSelectedEvidence] = useState("all");
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);
  const [bookmarkedOnly, setBookmarkedOnly] = useState(false);
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const limit = 100;

  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<ArtifactDetailResponse | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [rawOpen, setRawOpen] = useState(false);
  const [copied, setCopied] = useState("");
  const [exportErr, setExportErr] = useState("");

  useEffect(() => {
    if (initialAnchorId != null) {
      setAnchorId(initialAnchorId);
      setWindowMinutes(10);
      setPage(1);
      onClearInitialAnchor?.();
    }
  }, [initialAnchorId]);

  const loadDensity = async () => {
    const res = await api.getTimelineDensity(activeCase.case_id, {
      evidence_id: selectedEvidence,
      start_utc: startUtc,
      end_utc: endUtc,
      category,
      severity,
      hide_system_noise: hideNoise,
      bookmarked_only: bookmarkedOnly,
      q,
    });
    setDensity(res);
  };

  const loadTimeline = async () => {
    const res = await api.queryTimeline(activeCase.case_id, {
      evidence_id: selectedEvidence,
      start_utc: anchorId ? "" : startUtc,
      end_utc: anchorId ? "" : endUtc,
      anchor_id: anchorId ?? "",
      window_minutes: windowMinutes,
      category,
      severity,
      hide_system_noise: hideNoise,
      bookmarked_only: bookmarkedOnly,
      q,
      sort_dir: anchorId ? "asc" : "desc",
      page,
      limit,
    });
    setItems(res.items);
    setTotal(res.total);
    setAnchorObj(res.anchor);
    if (anchorId && res.items.some((i) => i.id === anchorId)) {
      setSelectedId(anchorId);
    }
  };

  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => setEvidences(d.evidences || [])).catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    loadDensity().catch(() => {});
  }, [activeCase.case_id, startUtc, endUtc, category, severity, hideNoise, bookmarkedOnly, q, selectedEvidence]);

  useEffect(() => {
    loadTimeline().catch(() => {});
  }, [activeCase.case_id, anchorId, windowMinutes, startUtc, endUtc, category, severity, hideNoise, bookmarkedOnly, q, selectedEvidence, page]);

  useEffect(() => {
    if (selectedId == null) {
      setDetail(null);
      return;
    }
    api.getArtifactDetail(activeCase.case_id, selectedId).then(setDetail).catch(() => setDetail(null));
  }, [activeCase.case_id, selectedId]);

  const toggleBookmark = async (id: number) => {
    await api.toggleEmailBookmark(activeCase.case_id, id);
    setItems((prev) => prev.map((it) => (it.id === id ? { ...it, is_bookmarked: !it.is_bookmarked } : it)));
    if (detail && detail.id === id) setDetail({ ...detail, is_bookmarked: !detail.is_bookmarked });
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (items.length === 0) return;
    const idx = items.findIndex((x) => x.id === selectedId);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = items[Math.min(items.length - 1, idx + 1)];
      if (next) { setSelectedId(next.id); setInspectorOpen(true); }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      const prev = items[Math.max(0, idx - 1)];
      if (prev) { setSelectedId(prev.id); setInspectorOpen(true); }
    }
  };

  const maxBucket = Math.max(1, ...(density?.buckets.map((b) => b.count) || [1]));

  const handleExportCsv = async () => {
    setExportErr("");
    try {
      const res = await fetch(exportUrl);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `PRAETOR_timeline_${activeCase.case_id}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setExportErr(`Error al exportar CSV: ${e}`);
    }
  };

  const exportUrl = `/api/cases/${activeCase.case_id}/timeline/export-csv?${new URLSearchParams({
    ...(anchorId ? { anchor_id: String(anchorId), window_minutes: String(windowMinutes) } : {}),
    ...(!anchorId && startUtc ? { start_utc: startUtc } : {}),
    ...(!anchorId && endUtc ? { end_utc: endUtc } : {}),
    ...(category ? { category } : {}),
    ...(severity !== "ALL" ? { severity } : {}),
    ...(q ? { q } : {}),
    hide_system_noise: String(hideNoise),
    bookmarked_only: String(bookmarkedOnly),
  })}`;

  return (
    <div tabIndex={0} onKeyDown={handleKeyDown} className="space-y-3 outline-none">
      {/* Gráfico de Densidad Interactivo */}
      <div className="bg-white border border-[#E5E7EB] rounded-lg p-3 space-y-2">
        <div className="flex items-center justify-between text-xs">
          <span className="font-semibold text-[#111827]">
            Densidad Temporal ({density?.total_events.toLocaleString() ?? 0} eventos · granularidad: {density?.granularity ?? "day"})
          </span>
          {(startUtc || endUtc) && !anchorId && (
            <button
              onClick={() => { setStartUtc(""); setEndUtc(""); setPage(1); }}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#F3F4F6] hover:bg-[#E5E7EB] text-[11px] text-[#111827]"
            >
              <RotateCcw className="w-3 h-3" /> Restablecer zoom
            </button>
          )}
        </div>
        {density && density.buckets.length > 0 ? (
          <div className="h-24 flex items-end gap-1 overflow-x-auto pt-2 pb-1">
            {density.buckets.map((b) => {
              const hPct = Math.max(8, Math.round((b.count / maxBucket) * 100));
              const hasAnchor = anchorObj && anchorObj.timestamp_utc && b.bucket === String(anchorObj.timestamp_utc).slice(0, b.bucket.length);
              return (
                <button
                  key={b.bucket}
                  onClick={() => { setAnchorId(null); setStartUtc(b.start_utc); setEndUtc(b.end_utc); setPage(1); }}
                  title={`${b.bucket}: ${b.count} eventos (${b.high_count} alta/media)`}
                  className="flex-1 min-w-[8px] max-w-[32px] h-full flex flex-col justify-end group"
                >
                  <div
                    style={{ height: `${hPct}%` }}
                    className={`w-full rounded-t transition-colors ${
                      hasAnchor ? "bg-amber-500" : b.high_count > 0 ? "bg-[#0B3DBA] group-hover:bg-blue-700" : "bg-blue-400 group-hover:bg-[#0B3DBA]"
                    }`}
                  />
                </button>
              );
            })}
          </div>
        ) : (
          <div className="h-12 flex items-center justify-center text-xs text-[#9CA3AF]">Sin eventos con fecha válida para graficar.</div>
        )}
      </div>

      {/* Barra de Filtros */}
      <div className="bg-white border border-[#E5E7EB] rounded-lg p-2.5 flex flex-wrap items-center gap-2 text-xs">
        <div className="relative flex-1 min-w-[180px]">
          <Search className="w-3.5 h-3.5 text-[#9CA3AF] absolute left-2.5 top-2" />
          <input
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
            placeholder="Filtrar eventos en la cronología..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#F9FAFB] border border-[#E5E7EB] rounded"
          />
        </div>
        <select value={category} onChange={(e) => { setCategory(e.target.value); setPage(1); }} className="px-2 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB]">
          <option value="">Todas las categorías</option>
          {CATEGORIES.filter(Boolean).map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <select value={selectedEvidence} onChange={(e) => { setSelectedEvidence(e.target.value); setPage(1); }} className="px-2 py-1 rounded bg-[#EFF6FF] border border-blue-200 text-xs font-medium text-[#0B3DBA] max-w-[230px]">
          <option value="all">Todas las evidencias</option>
          {evidences.map((ev) => (
            <option key={ev.evidence_id} value={ev.evidence_id}>
              [{ev.os_family === "macos" ? "macOS" : ev.os_family === "windows" ? "Windows" : ev.os_family}] {ev.filename} ({ev.evidence_id})
            </option>
          ))}
        </select>
        <select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} className="px-2 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB]">
          <option value="ALL">Sev: Todas</option>
          <option value="HIGH">Alta</option>
          <option value="MEDIUM">Media</option>
          <option value="INFO">Info</option>
        </select>
        <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] text-[11px] cursor-pointer">
          <input type="checkbox" checked={hideNoise} onChange={(e) => { setHideNoise(e.target.checked); setPage(1); }} className="accent-[#0B3DBA]" />
          Ocultar ruido sistema
        </label>
        <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] text-[11px] cursor-pointer">
          <input type="checkbox" checked={bookmarkedOnly} onChange={(e) => { setBookmarkedOnly(e.target.checked); setPage(1); }} className="accent-[#0B3DBA]" />
          Solo Marcados
        </label>
        <button type="button" onClick={handleExportCsv} className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#F9FAFB] hover:bg-[#F3F4F6] border border-[#E5E7EB] text-[11px] font-medium">
          <Download className="w-3.5 h-3.5" /> Exportar CSV
        </button>
        <button onClick={() => setInspectorOpen((v) => !v)} className="p-1.5 rounded border border-[#E5E7EB] text-[#6B7280] hover:text-[#111827]">
          {inspectorOpen ? <PanelRightClose className="w-3.5 h-3.5" /> : <PanelRightOpen className="w-3.5 h-3.5" />}
        </button>
      </div>

      {/* Banner de Tiempo Relativo (Pivote) */}
      {anchorId && anchorObj && (
        <div className="bg-[#EFF6FF] border border-blue-200 rounded-lg px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <Anchor className="w-4 h-4 text-[#0B3DBA] shrink-0" />
            <span className="text-[#1E3A8A] truncate">
              <strong>Tiempo Relativo</strong> alrededor de: <strong>{anchorObj.artifact_type}</strong> — {anchorObj.summary.slice(0, 80)} ({anchorObj.timestamp_madrid})
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {[
              { label: "±5 min", val: 5 },
              { label: "±10 min", val: 10 },
              { label: "±30 min", val: 30 },
              { label: "±1 hora", val: 60 },
              { label: "±24 horas", val: 1440 },
            ].map((w) => (
              <button
                key={w.val}
                onClick={() => { setWindowMinutes(w.val); setPage(1); }}
                className={`px-2 py-0.5 rounded text-[11px] font-medium border ${
                  windowMinutes === w.val ? "bg-[#0B3DBA] text-white border-[#0B3DBA]" : "bg-white text-[#1E3A8A] border-blue-200"
                }`}
              >
                {w.label}
              </button>
            ))}
            <button
              onClick={() => { setAnchorId(null); setAnchorObj(null); setPage(1); }}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white border border-rose-200 text-rose-700 text-[11px] font-medium"
            >
              <X className="w-3 h-3" /> Quitar ancla
            </button>
          </div>
        </div>
      )}

      {/* Tabla Cronológica + Inspector Lateral */}
      <div className="h-[calc(100vh-330px)] min-h-[420px] bg-white border border-[#E5E7EB] rounded-lg flex overflow-hidden">
        <div className="flex-1 flex flex-col min-w-0">
          <div className="flex-1 overflow-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-[#F9FAFB] sticky top-0 border-b border-[#E5E7EB] text-[11px] text-[#6B7280]">
                <tr>
                  <th className="px-3 py-2 whitespace-nowrap">Fecha (España)</th>
                  {anchorId && <th className="px-3 py-2 whitespace-nowrap">Δ Tiempo</th>}
                  <th className="px-3 py-2 whitespace-nowrap">Categoría / Sub-artefacto</th>
                  <th className="px-2 py-2">Sev.</th>
                  <th className="px-3 py-2">Ruta / Resumen</th>
                  <th className="px-2 py-2 text-right">Acciones</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F3F4F6]">
                {items.map((it) => {
                  const active = it.id === selectedId;
                  return (
                    <tr
                      key={it.id}
                      onClick={() => { setSelectedId(it.id); setInspectorOpen(true); }}
                      className={`cursor-pointer ${
                        it.is_anchor ? "bg-amber-50/80 border-l-4 border-l-amber-500" : active ? "bg-[#EFF6FF] border-l-2 border-l-[#0B3DBA]" : "hover:bg-[#F9FAFB]"
                      }`}
                    >
                      <td className="px-3 py-1.5 font-mono text-[11px] text-[#4B5563] whitespace-nowrap" title={it.timestamp_utc}>
                        {it.timestamp_madrid}
                      </td>
                      {anchorId && (
                        <td className="px-3 py-1.5 font-mono text-[11px] whitespace-nowrap">
                          {it.is_anchor ? (
                            <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-900 font-bold">★ ANCLA</span>
                          ) : (
                            <span className={it.delta_seconds && it.delta_seconds < 0 ? "text-slate-600" : "text-[#0B3DBA]"}>{it.delta_label}</span>
                          )}
                        </td>
                      )}
                      <td className="px-3 py-1.5 whitespace-nowrap">
                        <span className="text-[11px] font-medium text-[#111827]">{it.artifact_type}</span>
                        <span className="ml-1.5 text-[10px] text-[#6B7280]">({it.category})</span>
                      </td>
                      <td className="px-2 py-1.5 whitespace-nowrap">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                          it.severity === "high" || it.severity === "critical" ? "bg-rose-100 text-rose-700" :
                          it.severity === "medium" ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-600"
                        }`}>{it.severity}</span>
                      </td>
                      <td className="px-3 py-1.5 text-[#111827] max-w-[360px] truncate" title={`${it.logical_path} — ${it.summary}`}>
                        {it.summary}
                      </td>
                      <td className="px-2 py-1.5 text-right whitespace-nowrap space-x-1" onClick={(e) => e.stopPropagation()}>
                        <button
                          onClick={() => { setAnchorId(it.id); setPage(1); }}
                          title="Fijar Ancla (Tiempo Relativo)"
                          className="p-1 rounded hover:bg-[#E5E7EB] text-[#0B3DBA]"
                        >
                          <Anchor className="w-3.5 h-3.5 inline" />
                        </button>
                        <button onClick={() => toggleBookmark(it.id)} title="Marcar para Informe" className="p-1 rounded hover:bg-[#E5E7EB]">
                          <Bookmark className={`w-3.5 h-3.5 inline ${it.is_bookmarked ? "text-[#0B3DBA] fill-[#0B3DBA]" : "text-[#9CA3AF]"}`} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
                {items.length === 0 && (
                  <tr><td colSpan={anchorId ? 6 : 5} className="p-8 text-center text-xs text-[#6B7280]">Sin eventos en este rango temporal.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="px-3 py-2 border-t border-[#E5E7EB] bg-[#F9FAFB] flex items-center justify-between text-[11px] text-[#6B7280]">
            <span>{total.toLocaleString()} eventos en cronología</span>
            <div className="flex items-center gap-1.5">
              <button disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="px-2 py-0.5 rounded border border-[#E5E7EB] bg-white disabled:opacity-40">Anterior</button>
              <span className="font-mono">Pág. {page}</span>
              <button disabled={page * limit >= total} onClick={() => setPage((p) => p + 1)} className="px-2 py-0.5 rounded border border-[#E5E7EB] bg-white disabled:opacity-40">Siguiente</button>
            </div>
          </div>
        </div>

        {inspectorOpen && detail && (
          <aside className="w-96 shrink-0 border-l border-[#E5E7EB] bg-white overflow-y-auto p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-2">
              <span className="text-[11px] font-semibold text-[#0B3DBA]">{detail.category} / {detail.artifact_type}</span>
              <button onClick={() => setInspectorOpen(false)} className="text-[#6B7280] hover:text-[#111827]"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-1 text-xs bg-[#F9FAFB] border border-[#E5E7EB] rounded p-2.5">
              <div><strong>Madrid:</strong> <span className="font-mono">{detail.timestamp_madrid}</span></div>
              <div><strong>UTC:</strong> <span className="font-mono">{detail.timestamp_utc}</span></div>
              <div className="break-all"><strong>Ruta:</strong> <span className="font-mono text-[11px]">{detail.logical_path || "N/D"}</span></div>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              {detail.email_id != null && onOpenEmail && (
                <button onClick={onOpenEmail} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#EFF6FF] text-[#0B3DBA] border border-blue-200 font-medium">
                  <Mail className="w-3 h-3" /> Abrir en Visor de Correo
                </button>
              )}
              <button
                onClick={() => { navigator.clipboard.writeText(detail.fields.map((f) => `${f.key}: ${f.value}`).join("\n")); setCopied("ok"); setTimeout(() => setCopied(""), 1500); }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#F3F4F6] text-[#111827] border border-[#E5E7EB]"
              >
                <Copy className="w-3 h-3" /> {copied ? "Copiado" : "Copiar Ficha"}
              </button>
            </div>
            {detail.fields.length > 0 && (
              <div className="border border-[#E5E7EB] rounded divide-y divide-[#F3F4F6] text-[11px]">
                {detail.fields.map((f, i) => (
                  <div key={i} className="p-2 grid grid-cols-3 gap-2">
                    <span className="font-semibold text-[#4B5563] break-words">{f.key}</span>
                    <span className="col-span-2 font-mono text-[#111827] break-words">{f.value}</span>
                  </div>
                ))}
              </div>
            )}
            <div className="border border-[#E5E7EB] rounded">
              <button onClick={() => setRawOpen((v) => !v)} className="w-full px-3 py-2 flex items-center justify-between text-[11px] font-semibold bg-[#F9FAFB]">
                <span>Datos Crudos (Raw)</span>
                {rawOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              </button>
              {rawOpen && <pre className="p-2.5 max-h-48 overflow-auto font-mono text-[10px] bg-[#111827] text-slate-200 whitespace-pre-wrap break-all">{detail.raw_content}</pre>}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
};
