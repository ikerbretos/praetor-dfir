import React, { useEffect, useState } from "react";
import { AlertTriangle, Bookmark, Check, ChevronRight, Copy, Download, Folder, Inbox, Mail, Paperclip, Search, ShieldAlert, Trash2 } from "lucide-react";
import { api, DashboardEvidenceItem, CaseItem, EmailDetail, EmailFolderNode, EmailSummaryItem } from "../api/client";

function formatMadrid(utcStr: string): string {
  if (!utcStr) return "N/D";
  try {
    return new Date(utcStr).toLocaleString("es-ES", { timeZone: "Europe/Madrid", dateStyle: "short", timeStyle: "short" });
  } catch {
    return utcStr;
  }
}

export const EmailsView: React.FC<{ activeCase: CaseItem; onNavigateModules: () => void; onOpenTimeline?: (emailId: number) => void; onOpenConnections?: (query: string) => void }> = ({ activeCase, onNavigateModules, onOpenTimeline, onOpenConnections }) => {
  const [tree, setTree] = useState<EmailFolderNode[]>([]);
  const [counts, setCounts] = useState({ all: 0, deleted: 0, attachments: 0, spoofing: 0, bookmarked: 0 });
  const [filter, setFilter] = useState("all");
  const [selectedClient, setSelectedClient] = useState("");
  const [selectedFolder, setSelectedFolder] = useState("");
  const [q, setQ] = useState("");
  const [selectedEvidence, setSelectedEvidence] = useState("all");
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);
  const [sort, setSort] = useState("date_desc");
  const [groupThreads, setGroupThreads] = useState(false);

  const [emails, setEmails] = useState<EmailSummaryItem[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<EmailDetail | null>(null);
  const [detailTab, setDetailTab] = useState<"html" | "text" | "headers" | "attachments">("html");
  const [copiedKey, setCopiedKey] = useState("");
  const [errorMsg, setErrorMsg] = useState("");

  const loadFolders = async () => {
    const res = await api.getEmailFolders(activeCase.case_id, selectedEvidence);
    setTree(res.tree);
    setCounts(res.counts);
  };

  const loadEmails = async () => {
    const res = await api.listEmails(activeCase.case_id, {
        evidence_id: selectedEvidence,
      filter,
      client: selectedClient,
      folder: selectedFolder,
      q,
      sort,
      group_threads: groupThreads,
      page: 1,
      limit: 100,
    });
    setEmails(res.items);
    if (res.items.length > 0 && !res.items.some((e) => e.id === selectedId)) {
      setSelectedId(res.items[0].id);
    } else if (res.items.length === 0) {
      setSelectedId(null);
      setDetail(null);
    }
  };

  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => setEvidences(d.evidences || [])).catch(() => {});
  }, [activeCase.case_id, selectedEvidence]);

  useEffect(() => {
    loadFolders().catch((e) => setErrorMsg(`Error cargando carpetas: ${e}`));
  }, [activeCase.case_id]);

  useEffect(() => {
    loadEmails().catch((e) => setErrorMsg(`Error cargando correos: ${e}`));
  }, [activeCase.case_id, filter, selectedClient, selectedFolder, q, sort, groupThreads]);

  useEffect(() => {
    if (selectedId == null) {
      setDetail(null);
      return;
    }
    api.getEmailDetail(activeCase.case_id, selectedId).then(setDetail).catch(() => setDetail(null));
  }, [activeCase.case_id, selectedId]);

  const handleToggleBookmark = async (id: number) => {
    const res = await api.toggleEmailBookmark(activeCase.case_id, id);
    if (detail && detail.id === id) setDetail({ ...detail, is_bookmarked: res.is_bookmarked });
    setEmails((prev) => prev.map((e) => (e.id === id ? { ...e, is_bookmarked: res.is_bookmarked } : e)));
    loadFolders().catch((e) => setErrorMsg(`Error cargando carpetas: ${e}`));
  };

  const copyText = (key: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(""), 1500);
  };

  if (errorMsg) {
    return (
      <div className="bg-rose-50 border border-rose-200 text-rose-800 rounded-lg p-4 text-xs font-mono">
        {errorMsg}
      </div>
    );
  }

  if (counts.all === 0 && tree.length === 0) {
    return (
      <div className="bg-white border border-[#E5E7EB] rounded-lg p-10 text-center space-y-3">
        <Mail className="w-10 h-10 text-[#9CA3AF] mx-auto" />
        <h2 className="text-sm font-semibold text-[#111827]">No hay correos electrónicos extraídos en este caso</h2>
        <p className="text-xs text-[#6B7280] max-w-md mx-auto">
          Ejecuta el módulo <span className="font-mono font-semibold">email_parser</span> para analizar buzones de Thunderbird, Apple Mail (.emlx), Outlook (.pst/.msg) o archivos .eml/.mbox.
        </p>
        <button
          onClick={onNavigateModules}
          className="px-4 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white"
        >
          Ir a Ingesta y Módulos
        </button>
      </div>
    );
  }

  return (
    <div className="h-[calc(100vh-145px)] min-h-[520px] bg-white border border-[#E5E7EB] rounded-lg flex overflow-hidden">
      {/* Panel Izquierdo: Filtros Forenses y Carpetas */}
      <aside className="w-56 shrink-0 border-r border-[#E5E7EB] bg-[#F9FAFB] overflow-y-auto p-3 space-y-4">
        <div className="space-y-1">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-[#6B7280] px-2">Vistas Forenses</div>
          {[
            { id: "all", label: "Todos", count: counts.all, icon: <Inbox className="w-3.5 h-3.5" />, badge: "" },
            { id: "deleted", label: "Eliminados", count: counts.deleted, icon: <Trash2 className="w-3.5 h-3.5 text-rose-600" />, badge: "bg-rose-100 text-rose-700" },
            { id: "spoofing", label: "Alertas Spoofing", count: counts.spoofing, icon: <ShieldAlert className="w-3.5 h-3.5 text-amber-600" />, badge: "bg-amber-100 text-amber-700" },
            { id: "attachments", label: "Con adjuntos", count: counts.attachments, icon: <Paperclip className="w-3.5 h-3.5" />, badge: "" },
            { id: "bookmarked", label: "Marcados Perito", count: counts.bookmarked, icon: <Bookmark className="w-3.5 h-3.5 text-[#0B3DBA]" />, badge: "" },
          ].map((v) => (
            <button
              key={v.id}
              onClick={() => { setFilter(v.id); setSelectedClient(""); setSelectedFolder(""); }}
              className={`w-full flex items-center justify-between px-2 py-1.5 rounded text-xs transition-colors ${
                filter === v.id && !selectedFolder ? "bg-[#EFF6FF] text-[#0B3DBA] font-semibold" : "text-[#374151] hover:bg-white"
              }`}
            >
              <span className="flex items-center gap-2 truncate">{v.icon}<span className="truncate">{v.label}</span></span>
              <span className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono ${v.badge || "bg-[#E5E7EB] text-[#374151]"}`}>{v.count}</span>
            </button>
          ))}
        </div>

        <div className="space-y-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-[#6B7280] px-2">Buzones y Carpetas</div>
          {tree.map((node) => (
            <div key={node.client} className="space-y-0.5">
              <div className="px-2 py-1 text-[11px] font-semibold text-[#111827] flex items-center justify-between">
                <span className="flex items-center gap-1"><ChevronRight className="w-3 h-3 text-[#6B7280]" /> {node.client}</span>
                <span className="text-[10px] font-mono text-[#6B7280]">{node.total}</span>
              </div>
              {node.folders.map((f) => (
                <button
                  key={`${node.client}-${f.name}`}
                  onClick={() => { setFilter("all"); setSelectedClient(node.client); setSelectedFolder(f.name); }}
                  className={`w-full flex items-center justify-between pl-5 pr-2 py-1 rounded text-[11px] ${
                    selectedClient === node.client && selectedFolder === f.name ? "bg-[#EFF6FF] text-[#0B3DBA] font-semibold" : "text-[#4B5563] hover:bg-white"
                  }`}
                >
                  <span className="flex items-center gap-1.5 truncate"><Folder className="w-3 h-3 shrink-0" /><span className="truncate">{f.name}</span></span>
                  <span className="text-[10px] font-mono text-[#6B7280]">{f.count}</span>
                </button>
              ))}
            </div>
          ))}
        </div>
      </aside>

      {/* Panel Central: Lista de Correos */}
      <section className="w-96 shrink-0 border-r border-[#E5E7EB] flex flex-col bg-white">
        <div className="p-2.5 border-b border-[#E5E7EB] space-y-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#9CA3AF] absolute left-2.5 top-2.5" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Buscar remitente, asunto, cuerpo, IP..."
              className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#F9FAFB] border border-[#E5E7EB] rounded"
            />
          </div>
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <select value={sort} onChange={(e) => setSort(e.target.value)} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-2 py-1 text-[#374151]">
              <option value="date_desc">Más recientes</option>
              <option value="date_asc">Más antiguos</option>
              <option value="sender">Por remitente</option>
            </select>
            <button
              onClick={() => setGroupThreads((v) => !v)}
              className={`px-2 py-1 rounded border ${groupThreads ? "bg-[#EFF6FF] text-[#0B3DBA] border-[#0B3DBA]" : "bg-[#F9FAFB] text-[#4B5563] border-[#E5E7EB]"}`}
            >
              Agrupar hilos
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-[#F3F4F6]">
          {emails.map((e) => (
            <button
              key={e.id}
              onClick={() => setSelectedId(e.id)}
              className={`w-full text-left p-3 space-y-1 transition-colors ${selectedId === e.id ? "bg-[#EFF6FF]" : "hover:bg-[#F9FAFB]"}`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#111827] truncate">{e.from || "(Desconocido)"}</span>
                <span className="text-[10px] font-mono text-[#6B7280] shrink-0" title={e.date_utc}>{formatMadrid(e.date_utc)}</span>
              </div>
              <div className="text-xs font-medium text-[#1F2937] truncate">{e.subject}</div>
              <div className="text-[11px] text-[#6B7280] truncate">{e.snippet}</div>
              <div className="flex items-center gap-1.5 pt-0.5">
                {e.is_deleted && <span className="px-1.5 py-0.2 rounded bg-rose-100 text-rose-700 text-[9px] font-bold">ELIMINADO</span>}
                {e.spoofing_alert && <span className="px-1.5 py-0.2 rounded bg-amber-100 text-amber-800 text-[9px] font-bold">SPOOFING</span>}
                {e.attachments_count > 0 && <span className="inline-flex items-center gap-0.5 text-[10px] text-[#4B5563]"><Paperclip className="w-3 h-3" />{e.attachments_count}</span>}
                {e.is_bookmarked && <Bookmark className="w-3 h-3 text-[#0B3DBA] fill-[#0B3DBA]" />}
              </div>
            </button>
          ))}
          {emails.length === 0 && <div className="p-6 text-center text-xs text-[#6B7280]">Sin correos que coincidan con el filtro.</div>}
        </div>
      </section>

      {/* Panel Derecho: Visor Seguro de Lectura */}
      <main className="flex-1 flex flex-col min-w-0 bg-white">
        {!detail ? (
          <div className="flex-1 flex items-center justify-center text-xs text-[#6B7280]">Selecciona un correo para inspeccionarlo.</div>
        ) : (
          <>
            <div className="p-4 border-b border-[#E5E7EB] space-y-2">
              {(detail.is_deleted || detail.spoofing_alert) && (
                <div className={`px-3 py-2 rounded border text-xs flex items-center gap-2 ${detail.is_deleted ? "bg-rose-50 border-rose-200 text-rose-800" : "bg-amber-50 border-amber-200 text-amber-900"}`}>
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>
                    {detail.is_deleted && `Correo eliminado recuperado (${detail.x_mozilla_status ? `X-Mozilla-Status: ${detail.x_mozilla_status}` : `carpeta ${detail.folder}`}). `}
                    {detail.spoofing_alert && `Alerta de Spoofing: ${detail.spoof_reason}`}
                  </span>
                </div>
              )}

              <div className="flex items-start justify-between gap-3">
                <h2 className="text-base font-bold text-[#111827]">{detail.subject}</h2>
                <div className="flex items-center gap-2 shrink-0">
                  {onOpenTimeline && detail.date_utc && (
                    <button
                      onClick={() => onOpenTimeline(detail.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded text-xs font-medium bg-[#F9FAFB] text-[#111827] border border-[#E5E7EB] hover:bg-[#F3F4F6]"
                    >
                      Ver en Línea de Tiempo (±10 min)
                    </button>
                  )}
                  {onOpenConnections && detail.from && (
                    <button
                      onClick={() => onOpenConnections(detail.from)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded text-xs font-medium bg-[#F9FAFB] text-[#111827] border border-[#E5E7EB] hover:bg-[#F3F4F6]"
                    >
                      Ver en Conexiones
                    </button>
                  )}
                <button
                  onClick={() => handleToggleBookmark(detail.id)}
                  className={`shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold border ${
                    detail.is_bookmarked ? "bg-[#0B3DBA] text-white border-[#0B3DBA]" : "bg-white text-[#111827] border-[#E5E7EB] hover:bg-[#F9FAFB]"
                  }`}
                >
                  <Bookmark className="w-3.5 h-3.5" />
                  {detail.is_bookmarked ? "Marcado para Informe" : "Marcar para Informe"}
                </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-1 text-xs text-[#4B5563]">
                <div><strong>De:</strong> {detail.from}</div>
                <div><strong>Fecha (España):</strong> {formatMadrid(detail.date_utc)} <span className="font-mono text-[10px] text-[#9CA3AF]">({detail.date_utc || "N/D"})</span></div>
                <div><strong>Para:</strong> {detail.to || "N/D"}</div>
                {detail.cc && <div><strong>CC:</strong> {detail.cc}</div>}
                <div className="md:col-span-2 font-mono text-[10px] text-[#6B7280] truncate" title={detail.source_path}>
                  <strong>Origen:</strong> [{detail.client} / {detail.folder}] {detail.source_path}
                </div>
              </div>

              <div className="flex gap-1 pt-1 text-xs">
                {[
                  { id: "html", label: "Mensaje (HTML Seguro)" },
                  { id: "text", label: "Texto Plano" },
                  { id: "headers", label: "Cabeceras y Trazabilidad" },
                  { id: "attachments", label: `Adjuntos (${detail.attachments.length})` },
                ].map((t) => (
                  <button
                    key={t.id}
                    onClick={() => setDetailTab(t.id as typeof detailTab)}
                    className={`px-3 py-1 rounded font-medium border ${
                      detailTab === t.id ? "bg-[#EFF6FF] text-[#0B3DBA] border-[#0B3DBA]" : "bg-[#F9FAFB] text-[#4B5563] border-[#E5E7EB]"
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-4">
              {detailTab === "html" && (
                <div className="space-y-2 h-full flex flex-col">
                  <div className="text-[11px] text-[#6B7280] bg-[#F9FAFB] border border-[#E5E7EB] rounded px-2.5 py-1">
                    Contenido remoto y scripts bloqueados por seguridad forense (iframe sandbox).
                  </div>
                  <iframe
                    sandbox=""
                    srcDoc={detail.body_html}
                    title="Visor HTML Seguro"
                    className="w-full flex-1 min-h-[260px] border border-[#E5E7EB] rounded bg-white"
                  />
                </div>
              )}

              {detailTab === "text" && (
                <pre className="whitespace-pre-wrap font-mono text-xs text-[#111827] bg-[#F9FAFB] border border-[#E5E7EB] rounded p-3">
                  {detail.body_text || "(Sin contenido de texto plano)"}
                </pre>
              )}

              {detailTab === "headers" && (
                <div className="space-y-4 text-xs">
                  <div className="flex flex-wrap gap-2">
                    <span className="px-2 py-1 rounded bg-[#F3F4F6] font-mono">IP Origen: <strong>{detail.origin_ip}</strong></span>
                    <span className={`px-2 py-1 rounded font-mono ${detail.spf === "fail" ? "bg-rose-100 text-rose-800" : "bg-emerald-50 text-emerald-800"}`}>SPF: {detail.spf}</span>
                    <span className={`px-2 py-1 rounded font-mono ${detail.dkim === "fail" ? "bg-rose-100 text-rose-800" : "bg-emerald-50 text-emerald-800"}`}>DKIM: {detail.dkim}</span>
                    <span className={`px-2 py-1 rounded font-mono ${detail.dmarc === "fail" ? "bg-rose-100 text-rose-800" : "bg-emerald-50 text-emerald-800"}`}>DMARC: {detail.dmarc}</span>
                  </div>

                  {detail.received_hops.length > 0 && (
                    <table className="w-full border border-[#E5E7EB] text-[11px]">
                      <thead className="bg-[#F9FAFB]">
                        <tr><th className="p-2 text-left">Salto</th><th className="p-2 text-left">IP</th><th className="p-2 text-left">Detalle Received</th></tr>
                      </thead>
                      <tbody>
                        {detail.received_hops.map((h) => (
                          <tr key={h.hop} className="border-t border-[#E5E7EB]">
                            <td className="p-2 font-mono">{h.hop}</td>
                            <td className="p-2 font-mono font-semibold">{h.ip}</td>
                            <td className="p-2 font-mono text-[#4B5563] break-all">{h.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}

                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#111827]">Cabeceras Crudas Completas</span>
                      <button
                        onClick={() => copyText("headers", JSON.stringify(detail.headers_raw, null, 2))}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#F3F4F6] hover:bg-[#E5E7EB] text-[11px]"
                      >
                        {copiedKey === "headers" ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                        Copiar cabeceras
                      </button>
                    </div>
                    <pre className="max-h-60 overflow-y-auto font-mono text-[11px] bg-[#111827] text-slate-200 p-3 rounded">
                      {Object.entries(detail.headers_raw).map(([k, v]) => `${k}: ${v}`).join("\n")}
                    </pre>
                  </div>
                </div>
              )}

              {detailTab === "attachments" && (
                <div className="space-y-2">
                  {detail.attachments.length === 0 ? (
                    <div className="text-xs text-[#6B7280]">Este correo no contiene archivos adjuntos.</div>
                  ) : (
                    <table className="w-full border border-[#E5E7EB] text-xs">
                      <thead className="bg-[#F9FAFB]">
                        <tr>
                          <th className="p-2 text-left">Archivo</th>
                          <th className="p-2 text-left">Tamaño</th>
                          <th className="p-2 text-left">MIME</th>
                          <th className="p-2 text-left">SHA-256</th>
                          <th className="p-2 text-right">Acción</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.attachments.map((a) => (
                          <tr key={a.id} className="border-t border-[#E5E7EB]">
                            <td className="p-2 font-mono">
                              {a.filename}
                              {a.is_suspicious && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 text-[9px] font-bold">SOSPECHOSO</span>}
                              {a.is_mime_mismatch && <span className="ml-1.5 px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[9px] font-bold">MIME ≠ Extensión</span>}
                            </td>
                            <td className="p-2 font-mono">{a.size_bytes === 0 ? <span className="text-[#9CA3AF]">0 B (vacío)</span> : `${a.size_bytes} B`}</td>
                            <td className="p-2 font-mono text-[#6B7280]">{a.mime_type}</td>
                            <td className="p-2 font-mono text-[10px]">
                              <span title={a.sha256}>{a.sha256.slice(0, 16)}...</span>
                              <button onClick={() => copyText(`sha-${a.id}`, a.sha256)} className="ml-1 text-[#0B3DBA] hover:underline">
                                {copiedKey === `sha-${a.id}` ? "Copiado" : "Copiar"}
                              </button>
                            </td>
                            <td className="p-2 text-right space-x-1.5">
                              {a.mime_type.startsWith("image/") && a.size_bytes > 0 && (
                                <a
                                  href={`/api/cases/${activeCase.case_id}/emails/${detail.id}/attachments/${a.id}?preview=1`}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#F3F4F6] hover:bg-[#E5E7EB] text-[#111827] text-[11px]"
                                >
                                  Vista Previa
                                </a>
                              )}
                              <a
                                href={`/api/cases/${activeCase.case_id}/emails/${detail.id}/attachments/${a.id}`}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0B3DBA] text-white text-[11px]"
                              >
                                <Download className="w-3 h-3" /> Descargar
                              </a>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </main>
    </div>
  );
};
