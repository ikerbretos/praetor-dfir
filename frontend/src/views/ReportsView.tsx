import React, { useEffect, useState } from "react";
import { Download, Save, Sparkles } from "lucide-react";
import { api, CaseItem } from "../api/client";

export const ReportsView: React.FC<{ activeCase: CaseItem }> = ({ activeCase }) => {
  const [summary, setSummary] = useState("");
  const [backendUsed, setBackendUsed] = useState("");
  const [configuredMotor, setConfiguredMotor] = useState("");
  const [warningMsg, setWarningMsg] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.getSummary(activeCase.case_id).then((res) => setSummary(res.text));
    api.getAiSettings().then((cfg) => {
      const prov = cfg.ai_provider || cfg.mode || "ollama";
      const mod = cfg.ai_model || cfg.model_name || (prov === "gemini" ? "gemini-2.5-flash" : "");
      setConfiguredMotor(prov === "none" || prov === "deterministic" ? "Sin IA (Modo Determinista)" : `${prov}${mod ? ` / ${mod}` : ""}`);
    }).catch(() => {});
  }, [activeCase.case_id]);

  const handleGenerate = async () => {
    setLoading(true);
    setWarningMsg("");
    try {
      const res = await api.generateAiSummary(activeCase.case_id, { backend: "auto", actor: activeCase.examiner });
      setSummary(res.text);
      setBackendUsed(res.backend_used);
      if (res.warning) setWarningMsg(res.warning);
    } finally {
      setLoading(false);
    }
  };

  const handleSave = async () => {
    await api.saveSummary(activeCase.case_id, summary, activeCase.examiner);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#111827]">Generador de Informes Periciales</h1>
          <p className="text-xs text-[#6B7280]">Redacción asistida por IA (Local o API Externa) y exportación judicial PDF / DOCX.</p>
        </div>
        <div className="flex gap-2">
          <a
            href={`/api/cases/${activeCase.case_id}/reports/export/pdf`}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-rose-600/80 hover:bg-rose-600 text-xs font-semibold text-white"
          >
            <Download className="w-4 h-4" /> Descargar PDF
          </a>
          <a
            href={`/api/cases/${activeCase.case_id}/reports/export/docx`}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white"
          >
            <Download className="w-4 h-4" /> Descargar DOCX
          </a>
        </div>
      </div>

      <div className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <button
              onClick={handleGenerate}
              disabled={loading}
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-800 border border-amber-500/40 text-xs font-semibold"
            >
              <Sparkles className="w-4 h-4" />
              {loading ? "Redactando..." : "Generar Informe"}
            </button>
            {configuredMotor && (
              <span className="font-mono text-[11px] text-[#4B5563]">
                Motor configurado: <strong>{configuredMotor}</strong>
              </span>
            )}
          </div>
          {backendUsed && <span className="font-mono text-[11px] text-emerald-700">Ejecutado con: {backendUsed}</span>}
        </div>

        {warningMsg && (
          <div className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded p-2">
            {warningMsg}
          </div>
        )}

        <textarea
          value={summary}
          onChange={(e) => setSummary(e.target.value)}
          placeholder="El resumen ejecutivo aparecerá aquí para su revisión y firma..."
          className="w-full h-72 bg-white border border-[#E5E7EB] rounded p-3 text-xs text-[#111827] font-sans leading-relaxed"
        />

        <div className="flex justify-end">
          <button
            onClick={handleSave}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white"
          >
            <Save className="w-4 h-4" /> Guardar Resumen Editado
          </button>
        </div>
      </div>
    </div>
  );
};
