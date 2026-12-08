import React, { useEffect, useState } from "react";
import { FolderPlus, Play, Terminal, Zap } from "lucide-react";
import { api, CaseItem, EvidenceItem, PluginStatus } from "../api/client";

export const ModulesView: React.FC<{ activeCase: CaseItem }> = ({ activeCase }) => {
  const [modules, setModules] = useState<PluginStatus[]>([]);
  const [toolsMeta, setToolsMeta] = useState<Record<string, { install_hint: string; download_url: string }>>({});
  const [evidences, setEvidences] = useState<EvidenceItem[]>([]);
  const [selectedEvId, setSelectedEvId] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [logs, setLogs] = useState<string[]>([]);
  const [errorMsg, setErrorMsg] = useState("");

  const loadEvidences = async () => {
    const evs = await api.listEvidences(activeCase.case_id);
    setEvidences(evs);
    if (evs.length > 0 && !selectedEvId) {
      setSelectedEvId(evs[0].evidence_id);
    }
  };

  useEffect(() => {
    Promise.all([api.listModules(), api.getToolsStatus(), api.getCaseStats(activeCase.case_id)]).then(([mods, st, stats]) => {
      setModules(mods);
      const tMap: Record<string, { install_hint: string; download_url: string }> = {};
      st.tools.forEach((t) => {
        tMap[t.module_id] = { install_hint: t.install_hint, download_url: t.download_url };
      });
      setToolsMeta(tMap);
      const tos = stats.target_os;
      if (tos === "windows" || tos === "linux" || tos === "macos") {
        const compat = st.tools.filter((t) => t.installed && (t.supported_target_os.includes("any") || t.supported_target_os.includes(tos))).map((t) => t.module_id);
        setSelected(compat);
      }
    }).catch(() => api.listModules().then(setModules));
    loadEvidences().catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/cases/${activeCase.case_id}`);
    ws.onmessage = (ev) => {
      setLogs((prev) => [`[${new Date().toISOString()}] ${ev.data}`, ...prev.slice(0, 99)]);
    };
    return () => ws.close();
  }, [activeCase.case_id]);

  const toggle = (id: string) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleAddEvidence = async () => {
    setErrorMsg("");
    const res = await api.pickPath("file");
    if (!res.path) return;
    const parts = res.path.split(/[\\/]/);
    const fname = parts[parts.length - 1] || "Evidencia";
    const evType = fname.toLowerCase().endsWith(".e01") ? "E01" : "raw";
    const created = await api.registerEvidence(activeCase.case_id, {
      name: fname,
      source_path: res.path,
      evidence_type: evType,
      actor: activeCase.examiner,
    });
    await loadEvidences();
    setSelectedEvId(created.evidence_id);
  };

  const runSelected = async (ids: string[]) => {
    setErrorMsg("");
    const ev = evidences.find((e) => e.evidence_id === selectedEvId);
    if (!ev) {
      setErrorMsg("Selecciona o añade una evidencia antes de ejecutar módulos.");
      return;
    }
    if (ids.length === 0) {
      setErrorMsg("Marca al menos un módulo para ejecutar.");
      return;
    }
    await api.runModules(activeCase.case_id, {
      evidence_id: ev.evidence_id,
      evidence_path: ev.source_path,
      selected_modules: ids,
      actor: activeCase.examiner,
    });
    setLogs((prev) => [`[COLA] Lanzados sobre ${ev.name}: ${ids.join(", ")}`, ...prev]);
  };

  return (
    <div className="space-y-5">
      <div className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3 shadow-sm">
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedEvId}
            onChange={(e) => setSelectedEvId(e.target.value)}
            className="flex-1 min-w-[260px] bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 text-xs font-mono text-[#111827]"
          >
            {evidences.length === 0 && <option value="">-- Sin evidencias registradas en el caso --</option>}
            {evidences.map((ev) => (
              <option key={ev.evidence_id} value={ev.evidence_id}>
                {ev.name} ({ev.evidence_type}) — {ev.source_path}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleAddEvidence}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-white hover:bg-[#EFF6FF] text-[#0B3DBA] border border-[#0B3DBA] text-xs font-semibold"
          >
            <FolderPlus className="w-4 h-4" /> + Añadir evidencia
          </button>
          <button
            onClick={() => runSelected(["kape"])}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-700 border border-amber-300 text-xs font-semibold"
          >
            <Zap className="w-4 h-4" /> Modo Triage Rápido (KAPE)
          </button>
          <button
            onClick={() => runSelected(selected)}
            disabled={selected.length === 0}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] disabled:opacity-40 text-xs font-semibold text-white"
          >
            <Play className="w-4 h-4" /> Ejecutar ({selected.length})
          </button>
        </div>
        {errorMsg && <div className="text-xs font-medium text-rose-600 bg-rose-50 border border-rose-200 rounded px-3 py-2">{errorMsg}</div>}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {modules.map((m) => {
          const isSel = selected.includes(m.module_id);
          return (
            <div
              key={m.module_id}
              onClick={() => toggle(m.module_id)}
              className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                isSel ? "bg-[#EFF6FF] border-[#0B3DBA]" : "bg-white border-[#E5E7EB] hover:border-blue-300"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#111827]">{m.name}</span>
                <span className={`w-2 h-2 rounded-full ${m.is_available ? "bg-emerald-500" : "bg-rose-500"}`} />
              </div>
              <div className="text-[10px] font-mono text-[#0B3DBA] mt-0.5 uppercase">{m.category}</div>
              <div className="text-[11px] text-[#6B7280] mt-1 line-clamp-2">{m.description}</div>
              {!m.is_available && toolsMeta[m.module_id] && (
                <div className="mt-2 pt-1.5 border-t border-[#F3F4F6] text-[10px] text-amber-800 bg-amber-50/70 rounded px-2 py-1 space-y-0.5">
                  <div className="font-semibold">No instalado — Cómo configurar:</div>
                  <div>{toolsMeta[m.module_id].install_hint || "Configura la ruta del ejecutable en Herramientas."}</div>
                  {toolsMeta[m.module_id].download_url && (
                    <a
                      href={toolsMeta[m.module_id].download_url}
                      target="_blank"
                      rel="noreferrer"
                      onClick={(e) => e.stopPropagation()}
                      className="text-[#0B3DBA] underline inline-block"
                    >
                      Descargar herramienta
                    </a>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      <div className="bg-[#111827] border border-[#E5E7EB] rounded-lg p-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-blue-400 mb-2">
          <Terminal className="w-4 h-4" /> Consola de Progreso en Tiempo Real (WebSocket)
        </div>
        <div className="h-40 overflow-y-auto font-mono text-[11px] text-emerald-400 space-y-1">
          {logs.map((l, i) => (
            <div key={i}>{l}</div>
          ))}
          {logs.length === 0 && <div className="text-slate-500">Esperando ejecución de módulos...</div>}
        </div>
      </div>
    </div>
  );
};
