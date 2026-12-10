import React, { useCallback, useEffect, useState } from "react";
import { Bookmark, Clock, Download, FileCheck2, Lock, Save, ShieldCheck, Sparkles } from "lucide-react";
import { api, CaseItem, TimestampSealItem } from "../api/client";

export const ReportsView: React.FC<{ activeCase: CaseItem }> = ({ activeCase }) => {
  const [summary, setSummary] = useState("");
  const [backendUsed, setBackendUsed] = useState("");
  const [configuredMotor, setConfiguredMotor] = useState("");
  const [warningMsg, setWarningMsg] = useState("");
  const [loading, setLoading] = useState(false);

  const [bookmarksCount, setBookmarksCount] = useState(0);
  const [bookmarksOnly, setBookmarksOnly] = useState(false);
  const [includeAuditTrail, setIncludeAuditTrail] = useState(true);

  const [tsaUrl, setTsaUrl] = useState("https://freetsa.org/tsr");
  const [timestamps, setTimestamps] = useState<TimestampSealItem[]>([]);
  const [sealingTarget, setSealingTarget] = useState<string>("");
  const [tsaStatusMsg, setTsaStatusMsg] = useState("");
  const [tsaErrorMsg, setTsaErrorMsg] = useState("");

  const loadMeta = useCallback(() => {
    api.listBookmarks(activeCase.case_id).then((bms) => setBookmarksCount(bms.length)).catch(() => setBookmarksCount(0));
    api.listTimestamps(activeCase.case_id).then(setTimestamps).catch(() => setTimestamps([]));
    api.getTsaSettings().then((r) => setTsaUrl(r.tsa_url || "https://freetsa.org/tsr")).catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    api.getSummary(activeCase.case_id).then((res) => setSummary(res.text));
    api.getAiSettings().then((cfg) => {
      const prov = cfg.ai_provider || cfg.mode || "ollama";
      const mod = cfg.ai_model || cfg.model_name || (prov === "gemini" ? "gemini-2.5-flash" : "");
      setConfiguredMotor(prov === "none" || prov === "deterministic" ? "Sin IA (Modo Determinista)" : `${prov}${mod ? ` / ${mod}` : ""}`);
    }).catch(() => {});
    loadMeta();
  }, [activeCase.case_id, loadMeta]);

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

  const handleSealTsa = async (targetType: "audit_chain" | "latest_report") => {
    setSealingTarget(targetType);
    setTsaStatusMsg("");
    setTsaErrorMsg("");
    try {
      const sealed = await api.sealTimestamp(activeCase.case_id, {
        target_type: targetType,
        tsa_url: tsaUrl,
        actor: activeCase.examiner,
      });
      setTsaStatusMsg(`Sello RFC 3161 emitido (${sealed.status}) para ${sealed.target_name}.`);
      await loadMeta();
    } catch (err) {
      setTsaErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSealingTarget("");
    }
  };

  const exportQuery = `actor=${encodeURIComponent(activeCase.examiner || "perito")}&bookmarks_only=${bookmarksOnly}&include_audit_trail=${includeAuditTrail}`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#111827]">Generador de Informes Periciales</h1>
          <p className="text-xs text-[#6B7280]">Redacción asistida por IA (Local o API Externa) y exportación judicial PDF / DOCX (UNE 71506).</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex flex-wrap items-center gap-3 bg-white border border-[#E5E7EB] rounded-md px-3 py-1.5 text-xs">
            <label className="inline-flex items-center gap-1.5 cursor-pointer text-[#111827]">
              <input
                type="checkbox"
                checked={bookmarksOnly}
                onChange={(e) => setBookmarksOnly(e.target.checked)}
                className="rounded border-[#D1D5DB] text-[#0B3DBA] focus:ring-[#0B3DBA]"
              />
              <Bookmark className="w-3.5 h-3.5 text-[#0B3DBA]" />
              <span>Exportar solo hallazgos marcados</span>
              <span className="px-1.5 py-0.5 rounded bg-[#EFF6FF] text-[#0B3DBA] font-mono text-[10px]">
                {bookmarksCount} marcadores
              </span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer text-[#111827] border-l border-[#E5E7EB] pl-3">
              <input
                type="checkbox"
                checked={includeAuditTrail}
                onChange={(e) => setIncludeAuditTrail(e.target.checked)}
                className="rounded border-[#D1D5DB] text-[#0B3DBA] focus:ring-[#0B3DBA]"
              />
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
              <span>Incluir anexo de Audit Trail (cadena SHA-256)</span>
            </label>
          </div>
          <div className="flex gap-2">
            <a
              href={`/api/cases/${activeCase.case_id}/reports/export/pdf?${exportQuery}`}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-rose-600/80 hover:bg-rose-600 text-xs font-semibold text-white"
            >
              <Download className="w-4 h-4" /> Descargar PDF
            </a>
            <a
              href={`/api/cases/${activeCase.case_id}/reports/export/docx?${exportQuery}`}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white"
            >
              <Download className="w-4 h-4" /> Descargar DOCX
            </a>
          </div>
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

      {/* Bloque opt-in de Sellado de Tiempo Criptográfico TSA RFC 3161 */}
      <div className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[#111827]">
              <Clock className="w-4 h-4 text-[#0B3DBA]" /> Sellado de Tiempo Criptográfico (TSA RFC 3161 · Opt-In)
            </div>
            <p className="text-[11px] text-[#6B7280] flex items-center gap-1 mt-0.5">
              <Lock className="w-3 h-3" /> Privacidad garantizada: nunca se envían archivos ni datos del caso; únicamente el digest SHA-256 al pulsar Sellar ({tsaUrl}).
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={Boolean(sealingTarget)}
              onClick={() => handleSealTsa("audit_chain")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-white border border-[#0B3DBA] text-[#0B3DBA] hover:bg-[#EFF6FF] text-xs font-semibold disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              {sealingTarget === "audit_chain" ? "Sellando cadena..." : "Sellar Cadena de Auditoría"}
            </button>
            <button
              type="button"
              disabled={Boolean(sealingTarget)}
              onClick={() => handleSealTsa("latest_report")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white text-xs font-semibold disabled:opacity-50"
            >
              <FileCheck2 className="w-3.5 h-3.5" />
              {sealingTarget === "latest_report" ? "Sellando informe..." : "Sellar Último Informe PDF/DOCX"}
            </button>
          </div>
        </div>

        {tsaStatusMsg && (
          <div className="text-xs text-emerald-700 bg-emerald-50 border border-emerald-200 rounded px-3 py-2">{tsaStatusMsg}</div>
        )}
        {tsaErrorMsg && (
          <div className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded px-3 py-2">{tsaErrorMsg}</div>
        )}

        {timestamps.length > 0 && (
          <div className="border border-[#E5E7EB] rounded overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-[#F9FAFB] border-b border-[#E5E7EB] text-[11px] text-[#6B7280]">
                <tr>
                  <th className="px-3 py-2">Objetivo</th>
                  <th className="px-3 py-2">SHA-256</th>
                  <th className="px-3 py-2">Autoridad TSA</th>
                  <th className="px-3 py-2">Fecha (UTC)</th>
                  <th className="px-3 py-2">Token .tsr</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F3F4F6]">
                {timestamps.map((ts) => (
                  <tr key={ts.id}>
                    <td className="px-3 py-1.5 font-medium text-[#111827]">{ts.target_name}</td>
                    <td className="px-3 py-1.5 font-mono text-[11px] text-[#374151]" title={ts.sha256_hash}>
                      {ts.sha256_hash.slice(0, 16)}...
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[11px] text-[#4B5563]">{ts.tsa_url}</td>
                    <td className="px-3 py-1.5 font-mono text-[11px] text-[#6B7280]">{ts.timestamp_utc.slice(0, 19).replace("T", " ")}</td>
                    <td className="px-3 py-1.5">
                      {ts.tsr_exists ? (
                        <a
                          href={`/api/cases/${activeCase.case_id}/timestamps/${ts.id}/download`}
                          className="inline-flex items-center gap-1 text-[#0B3DBA] hover:underline font-semibold"
                        >
                          <Download className="w-3 h-3" /> {ts.tsr_filename || `seal_${ts.id}.tsr`}
                        </a>
                      ) : (
                        <span className="text-[#9CA3AF]">No disponible</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
