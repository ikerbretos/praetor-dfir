import React, { useEffect, useState } from "react";
import { Activity, Edit3, Folder, FolderOpen, Plus, RefreshCw, Search, Trash2, X } from "lucide-react";
import { api, CaseItem, EvidenceItem } from "../api/client";
import { AnalyzeModal } from "../components/AnalyzeModal";

interface CasesViewProps {
  activeCase: CaseItem | null;
  onSelectCase: (c: CaseItem) => void;
}

export const CasesView: React.FC<CasesViewProps> = ({ activeCase, onSelectCase }) => {
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [evidencesMap, setEvidencesMap] = useState<Record<string, EvidenceItem[]>>({});
  const [auditEvents, setAuditEvents] = useState<Record<string, unknown>[]>([]);
  const [examinerName, setExaminerName] = useState("Perito");
  const [searchTerm, setSearchTerm] = useState("");

  const [showCaseModal, setShowCaseModal] = useState(false);
  const [showEvModal, setShowEvModal] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState({ case_number: "", title: "", examiner: "", requester: "", description: "" });
  const [manualPath, setManualPath] = useState("");
  const [analyzeEv, setAnalyzeEv] = useState<{ c: CaseItem; ev: EvidenceItem } | null>(null);
  const [msg, setMsg] = useState("");

  const refreshAll = async () => {
    const list = await api.listCases();
    setCases(list);
    const evMap: Record<string, EvidenceItem[]> = {};
    await Promise.all(
      list.map(async (c) => {
        try {
          evMap[c.case_id] = await api.listEvidences(c.case_id);
        } catch {
          evMap[c.case_id] = [];
        }
      })
    );
    setEvidencesMap(evMap);
    const target = activeCase || list[0];
    if (target) {
      api.getAuditLogs(target.case_id).then(setAuditEvents).catch(() => setAuditEvents([]));
    }
  };

  useEffect(() => {
    refreshAll();
    api.getProfile().then((p) => {
      if (p.full_name) {
        setExaminerName(p.full_name);
        setForm((prev) => ({ ...prev, examiner: prev.examiner || p.full_name }));
      }
    }).catch(() => {});
  }, []);

  const handleSubmitCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.case_number || !form.title || !form.examiner) return;
    if (editingId) {
      await api.updateCase(editingId, form);
      setEditingId(null);
    } else {
      const created = await api.createCase(form);
      onSelectCase(created);
    }
    setShowCaseModal(false);
    setForm((prev) => ({ case_number: "", title: "", examiner: prev.examiner, requester: "", description: "" }));
    await refreshAll();
  };

  const registerEvidencePath = async (targetCase: CaseItem, rawPath: string, isDir = false) => {
    const clean = rawPath.trim().replace(/^"|"$/g, "");
    if (!clean) return;
    const parts = clean.split(/[\\/]/);
    const fname = parts[parts.length - 1] || "Evidencia";
    const evType = isDir ? "folder" : (fname.toLowerCase().endsWith(".e01") ? "E01" : "raw");
    await api.registerEvidence(targetCase.case_id, {
      name: fname,
      source_path: clean,
      evidence_type: evType,
      actor: targetCase.examiner,
      notes: "Registrada en Portal de Casos",
    });
    setMsg(`Evidencia '${fname}' registrada en ${targetCase.case_number}.`);
    setShowEvModal(false);
    setManualPath("");
    await refreshAll();
  };

  const handleAnalyzeCase = async (c: CaseItem) => {
    const evs = evidencesMap[c.case_id] || [];
    if (evs.length > 0) {
      setAnalyzeEv({ c, ev: evs[0] });
    } else {
      onSelectCase(c);
      setShowEvModal(true);
    }
  };

  const filteredCases = cases.filter(
    (c) =>
      c.case_number.toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
      c.examiner.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Cabecera de bienvenida */}
      <div className="space-y-3">
        <h1 className="text-2xl font-bold text-[#111827]">Bienvenido, {examinerName}</h1>
        <div className="flex flex-wrap gap-3">
          <button
            onClick={() => { setEditingId(null); setShowCaseModal(true); }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-[#0B3DBA] hover:bg-[#092F96] text-white text-xs font-semibold shadow-sm transition-colors"
          >
            <Plus className="w-4 h-4" /> Crear caso
          </button>
          <button
            onClick={() => setShowEvModal(true)}
            disabled={cases.length === 0}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-white hover:bg-[#EFF6FF] text-[#0B3DBA] border border-[#0B3DBA] text-xs font-semibold shadow-sm disabled:opacity-40 transition-colors"
          >
            <FolderOpen className="w-4 h-4" /> Añadir evidencia
          </button>
        </div>
        {msg && <div className="text-xs font-mono text-emerald-700 bg-emerald-50 border border-emerald-200 rounded px-3 py-1.5">{msg}</div>}
      </div>

      {/* Fila superior de 2 columnas (50% / 50%) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Tarjeta izquierda: Eventos */}
        <div className="bg-white border border-[#E5E7EB] rounded-lg shadow-sm overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-[#E5E7EB] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-[#111827]">Eventos</span>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-[#EFF6FF] text-[#0B3DBA]">
                {auditEvents.length}
              </span>
            </div>
            <button onClick={refreshAll} className="p-1 text-[#6B7280] hover:text-[#0B3DBA]" title="Refrescar">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="divide-y divide-[#E5E7EB] max-h-56 overflow-y-auto">
            {auditEvents.slice(0, 15).map((ev, idx) => (
              <div key={idx} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs hover:bg-[#F9FAFB]">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Activity className="w-3.5 h-3.5 text-[#0B3DBA] shrink-0" />
                  <div className="min-w-0">
                    <div className="font-semibold text-[#111827] truncate">{String(ev.action)}</div>
                    <div className="text-[11px] text-[#4B5563] truncate">{String(ev.module)} · {String(ev.actor)}</div>
                  </div>
                </div>
                <span className="text-[11px] text-[#6B7280] font-mono shrink-0">
                  {String(ev.timestamp_utc || "").slice(0, 19).replace("T", " ")}
                </span>
              </div>
            ))}
            {auditEvents.length === 0 && <div className="p-6 text-center text-xs text-[#6B7280]">Sin eventos registrados todavía.</div>}
          </div>
        </div>

        {/* Tarjeta derecha: Vistos recientemente */}
        <div className="bg-white border border-[#E5E7EB] rounded-lg shadow-sm overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-[#E5E7EB] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-[#111827]">Vistos recientemente</span>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-[#EFF6FF] text-[#0B3DBA]">
                {cases.slice(0, 5).length}
              </span>
            </div>
            <button onClick={refreshAll} className="p-1 text-[#6B7280] hover:text-[#0B3DBA]" title="Refrescar">
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="divide-y divide-[#E5E7EB] max-h-56 overflow-y-auto">
            {cases.slice(0, 5).map((c) => (
              <div key={c.case_id} onClick={() => onSelectCase(c)} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs cursor-pointer hover:bg-[#F9FAFB]">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Folder className="w-4 h-4 text-[#0B3DBA] shrink-0" />
                  <div className="min-w-0">
                    <span className="font-semibold text-[#0B3DBA] hover:underline mr-2">{c.case_number}</span>
                    <span className="text-[#4B5563] truncate">{c.title}</span>
                  </div>
                </div>
                <span className="text-[11px] text-[#6B7280] font-mono shrink-0">{c.created_at_utc.slice(0, 10)}</span>
              </div>
            ))}
            {cases.length === 0 && <div className="p-6 text-center text-xs text-[#6B7280]">No hay expedientes recientes.</div>}
          </div>
        </div>
      </div>

      {/* Sección inferior: Tus casos abiertos */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="text-base font-bold text-[#111827]">Tus casos abiertos</h2>
            <span className="text-xs text-[#6B7280] font-medium">({filteredCases.length} de {cases.length})</span>
          </div>
          <div className="relative w-64">
            <Search className="w-3.5 h-3.5 text-[#6B7280] absolute left-3 top-2.5" />
            <input
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Buscar caso..."
              className="w-full bg-white border border-[#E5E7EB] rounded-md pl-8 pr-3 py-1.5 text-xs text-[#111827] focus:outline-none focus:border-[#0B3DBA]"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filteredCases.map((c) => {
            const evCount = (evidencesMap[c.case_id] || []).length;
            const statusLabel = evCount > 0 ? "En análisis" : "Pendiente";
            return (
              <div key={c.case_id} className="bg-white border border-[#E5E7EB] rounded-lg shadow-sm overflow-hidden flex min-h-[124px]">
                {/* Franja izquierda azul sólido (~28%) */}
                <div className="w-[28%] bg-[#0B3DBA] text-white flex flex-col items-center justify-center p-2 gap-1.5 shrink-0">
                  <Folder className="w-7 h-7 text-white" />
                  <span className="text-[10px] font-medium text-blue-100 text-center">{statusLabel}</span>
                </div>
                {/* Cuerpo derecho blanco (~72%) */}
                <div className="w-[72%] p-3.5 flex flex-col justify-between min-w-0">
                  <div>
                    <div className="flex items-center justify-between gap-1">
                      <button onClick={() => onSelectCase(c)} className="text-xs font-bold text-[#0B3DBA] hover:underline truncate">
                        {c.case_number}
                      </button>
                      <button
                        onClick={() => {
                          setEditingId(c.case_id);
                          setForm({ case_number: c.case_number, title: c.title, examiner: c.examiner, requester: c.requester, description: c.description });
                          setShowCaseModal(true);
                        }}
                        className="text-[#6B7280] hover:text-[#0B3DBA]"
                        title="Editar"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                    <div className="text-sm font-semibold text-[#111827] truncate mt-0.5">{c.title}</div>
                    <div className="text-[11px] text-[#4B5563] truncate mt-1">Perito: {c.examiner}</div>
                    <div className="text-[11px] text-[#6B7280]">Evidencias: {evCount}</div>
                  </div>
                  <div className="flex items-center gap-3 pt-2 border-t border-[#E5E7EB] text-[11px] font-semibold">
                    <button onClick={() => onSelectCase(c)} className="text-[#0B3DBA] hover:underline">Abrir</button>
                    <button onClick={() => handleAnalyzeCase(c)} className="text-[#0B3DBA] hover:underline">Analizar</button>
                    <button
                      onClick={async () => {
                        if (!window.confirm(`¿Eliminar ${c.case_number}?`)) return;
                        await api.deleteCase(c.case_id);
                        await refreshAll();
                      }}
                      className="text-rose-600 hover:underline ml-auto inline-flex items-center gap-0.5"
                    >
                      <Trash2 className="w-3 h-3" /> Eliminar
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Modal Crear/Editar Caso */}
      {showCaseModal && (
        <div className="fixed inset-0 bg-black/40 z-50 flex items-center justify-center p-4">
          <form onSubmit={handleSubmitCase} className="bg-white border border-[#E5E7EB] rounded-lg shadow-xl w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-2">
              <h3 className="text-sm font-bold text-[#111827]">{editingId ? "Editar Expediente" : "Crear Nuevo Caso"}</h3>
              <button type="button" onClick={() => setShowCaseModal(false)} className="text-[#6B7280]"><X className="w-4 h-4" /></button>
            </div>
            <input required placeholder="Nº Expediente (ej. EXP-2026-001)" value={form.case_number} onChange={(e) => setForm({ ...form, case_number: e.target.value })} className="w-full border border-[#E5E7EB] rounded px-3 py-2" />
            <input required placeholder="Título del caso" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} className="w-full border border-[#E5E7EB] rounded px-3 py-2" />
            <input required placeholder="Perito responsable" value={form.examiner} onChange={(e) => setForm({ ...form, examiner: e.target.value })} className="w-full border border-[#E5E7EB] rounded px-3 py-2" />
            <input placeholder="Juzgado / Solicitante" value={form.requester} onChange={(e) => setForm({ ...form, requester: e.target.value })} className="w-full border border-[#E5E7EB] rounded px-3 py-2" />
            <textarea placeholder="Objeto de la pericial..." value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} className="w-full border border-[#E5E7EB] rounded px-3 py-2 h-20" />
            <button type="submit" className="w-full py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold">
              {editingId ? "Guardar Cambios" : "Crear Caso"}
            </button>
          </form>
        </div>
      )}

      {/* Modal Añadir Evidencia */}
      {showEvModal && (activeCase || cases[0]) && (
        <div className="fixed inset-0 bg-black/40 z-50 flex items-center justify-center p-4">
          <div className="bg-white border border-[#E5E7EB] rounded-lg shadow-xl w-full max-w-lg p-5 space-y-4 text-xs">
            <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-2">
              <h3 className="text-sm font-bold text-[#111827]">Añadir Evidencia a {(activeCase || cases[0]).case_number}</h3>
              <button onClick={() => setShowEvModal(false)} className="text-[#6B7280]"><X className="w-4 h-4" /></button>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={async () => {
                  const r = await api.pickPath("file");
                  if (r.path) await registerEvidencePath(activeCase || cases[0], r.path, false);
                }}
                className="flex-1 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold"
              >
                Seleccionar Archivo (.E01/.dd/.mem)
              </button>
              <button
                type="button"
                onClick={async () => {
                  const r = await api.pickPath("dir");
                  if (r.path) await registerEvidencePath(activeCase || cases[0], r.path, true);
                }}
                className="flex-1 py-2 rounded bg-white border border-[#0B3DBA] text-[#0B3DBA] font-semibold"
              >
                Seleccionar Carpeta
              </button>
            </div>
            <div className="flex gap-2">
              <input
                value={manualPath}
                onChange={(e) => setManualPath(e.target.value)}
                placeholder="O pega la ruta completa aquí..."
                className="flex-1 border border-[#E5E7EB] rounded px-3 py-2 font-mono"
              />
              <button
                type="button"
                onClick={() => registerEvidencePath(activeCase || cases[0], manualPath, false)}
                className="px-4 py-2 rounded bg-[#0B3DBA] text-white font-semibold"
              >
                Registrar
              </button>
            </div>
          </div>
        </div>
      )}

      {analyzeEv && <AnalyzeModal activeCase={analyzeEv.c} evidence={analyzeEv.ev} onClose={() => setAnalyzeEv(null)} />}
    </div>
  );
};
