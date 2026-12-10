import React, { useEffect, useState } from "react";
import { AlertCircle, Check, ChevronDown, ChevronUp, Loader2, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";
import { api, AuditVerifyResponse, CaseItem } from "../api/client";

type AnalysisState = "idle" | "running" | "completed" | "error";

export const AuditFooter: React.FC<{ activeCase: CaseItem | null }> = ({ activeCase }) => {
  const [open, setOpen] = useState(false);
  const [logs, setLogs] = useState<Record<string, unknown>[]>([]);
  const [chainState, setChainState] = useState<AuditVerifyResponse | null>(null);
  const [analysisState, setAnalysisState] = useState<AnalysisState>("idle");
  const [liveStatus, setLiveStatus] = useState("");

  useEffect(() => {
    if (!activeCase) {
      setChainState(null);
      return;
    }
    api.getAuditLogs(activeCase.case_id).then(setLogs).catch(() => setLogs([]));
    api.verifyAuditChain(activeCase.case_id).then(setChainState).catch(() => setChainState(null));
  }, [activeCase?.case_id, open, liveStatus, analysisState]);

  useEffect(() => {
    if (!activeCase) {
      setAnalysisState("idle");
      setLiveStatus("");
      return;
    }

    // Restaurar estado tras F5 o cambio de caso
    api.getAnalysisStatus(activeCase.case_id).then((st) => {
      setAnalysisState(st.status);
      if (st.status === "running") {
        setLiveStatus(st.message || `Analizando: ${st.current_module || "..."} (${st.completed_modules}/${st.total_modules})...`);
      } else if (st.status === "completed") {
        setLiveStatus("Análisis completado");
      } else if (st.status === "error") {
        setLiveStatus(st.error_detail ? `Análisis finalizado con errores: ${st.error_detail}` : "Análisis finalizado con errores");
      } else {
        setLiveStatus("");
      }
    }).catch(() => {});

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/cases/${activeCase.case_id}`);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "task_started") {
          setAnalysisState("running");
          setLiveStatus("Iniciando análisis...");
        } else if (msg.type === "module_started") {
          setAnalysisState("running");
          setLiveStatus(`Analizando: ${msg.module_id}...`);
        } else if (msg.type === "module_finished") {
          const r = msg.result;
          setLiveStatus(r.success ? `Procesado: ${r.module_id} (${r.records_ingested})` : `Aviso ${r.module_id}: ${r.error_message}`);
        } else if (msg.type === "task_completed") {
          const isErr = msg.status === "error";
          setAnalysisState(isErr ? "error" : "completed");
          setLiveStatus(isErr ? (msg.error_detail ? `Análisis finalizado con errores: ${msg.error_detail}` : "Análisis finalizado con errores") : "Análisis completado");
        }
      } catch {
        // ignore non-json
      }
    };
    return () => ws.close();
  }, [activeCase?.case_id]);

  return (
    <div className="bg-white border-t border-[#E5E7EB] shrink-0">
      <button
        onClick={() => setOpen(!open)}
        className="w-full px-4 py-1.5 flex items-center justify-between text-[11px] font-mono text-[#4B5563] hover:bg-[#F9FAFB]"
      >
        <span className="flex items-center gap-2 min-w-0">
          <Terminal className="w-3.5 h-3.5 text-[#0B3DBA] shrink-0" />
          <span className="font-semibold text-[#111827] shrink-0">Registro de Actividad</span>
          {analysisState === "running" && liveStatus && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#EFF6FF] text-[#0B3DBA] border border-blue-200 truncate">
              <Loader2 className="w-3 h-3 animate-spin shrink-0" />
              <span className="truncate">{liveStatus}</span>
            </span>
          )}
          {analysisState === "completed" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 font-semibold">
              <Check className="w-3 h-3 shrink-0" />
              <span>Análisis completado</span>
            </span>
          )}
          {analysisState === "error" && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 font-semibold">
              <AlertCircle className="w-3 h-3 shrink-0" />
              <span className="truncate max-w-md" title={liveStatus}>{liveStatus || "Análisis finalizado con errores"}</span>
            </span>
          )}
          {analysisState === "idle" && activeCase && <span className="text-[#6B7280]">({logs.length} eventos recientes)</span>}
          {activeCase && chainState && (
            <span
              title={
                chainState.valid
                  ? `Cadena SHA-256 verificada (${chainState.verified_entries}/${chainState.total_entries} entradas) · Último hash: ${chainState.last_hash}`
                  : `Integridad rota en entrada #${chainState.broken_at_id ?? "?"}`
              }
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-semibold ${
                chainState.valid
                  ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                  : "bg-rose-50 text-rose-700 border-rose-200"
              }`}
            >
              {chainState.valid ? <ShieldCheck className="w-3 h-3" /> : <ShieldAlert className="w-3 h-3" />}
              {chainState.valid ? "Cadena íntegra ✓" : "Alerta de integridad"}
            </span>
          )}
        </span>
        {open ? <ChevronDown className="w-3.5 h-3.5 shrink-0" /> : <ChevronUp className="w-3.5 h-3.5 shrink-0" />}
      </button>

      {open && (
        <div className="h-40 overflow-y-auto px-4 py-2 bg-[#111827] font-mono text-[11px] space-y-1">
          {logs.map((l, i) => (
            <div key={i} className="text-slate-300 flex gap-2">
              <span className="text-blue-400 shrink-0">{String(l.timestamp_utc)}</span>
              <span className="text-amber-400 shrink-0">[{String(l.actor)}]</span>
              <span className={`shrink-0 ${String(l.status) === "error" || String(l.action).includes("error") ? "text-rose-400 font-semibold" : "text-emerald-400"}`}>{String(l.action)}</span>
              <span className="truncate">{String(l.module)} {l.command ? `— ${String(l.command)}` : ""}</span>
            </div>
          ))}
          {logs.length === 0 && <div className="text-slate-500">Sin eventos de actividad en el caso activo.</div>}
        </div>
      )}
    </div>
  );
};
