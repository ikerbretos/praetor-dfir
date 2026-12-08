import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bookmark,
  ChevronDown,
  ChevronUp,
  Copy,
  Database,
  HardDrive,
  Laptop,
  Monitor,
  Server,
  ShieldAlert,
  Trash2,
  User,
} from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  CaseDashboardResponse,
  CaseItem,
  TimelineDensityResponse,
  api,
} from "../api/client";

interface DashboardViewProps {
  activeCase: CaseItem;
  onOpenExplorer?: (opts?: { category?: string; highSev?: boolean; q?: string }) => void;
  onOpenBookmarks?: () => void;
  onOpenConnections?: (userQuery: string) => void;
  onOpenTimeline?: (opts?: { startUtc?: string; endUtc?: string }) => void;
}

function OsIcon({ osFamily }: { osFamily: string }) {
  const f = (osFamily || "").toLowerCase();
  if (f === "macos") return <Laptop className="w-6 h-6 text-[#111827]" />;
  if (f === "windows") return <Monitor className="w-6 h-6 text-[#0B3DBA]" />;
  if (f === "linux") return <Server className="w-6 h-6 text-amber-600" />;
  return <HardDrive className="w-6 h-6 text-[#6B7280]" />;
}

function formatBytes(bytes: number): string {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  activeCase,
  onOpenExplorer,
  onOpenBookmarks,
  onOpenConnections,
  onOpenTimeline,
}) => {
  const [data, setData] = useState<CaseDashboardResponse | null>(null);
  const [density, setDensity] = useState<TimelineDensityResponse["buckets"]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [copiedHash, setCopiedHash] = useState("");
  const [auditOpen, setAuditOpen] = useState(false);
  const [retryKey, setRetryKey] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    const cid = activeCase.case_id;
    Promise.all([
      api.getCaseDashboard(cid),
      api.getTimelineDensity(cid, { hide_system_noise: true }).catch(() => ({ buckets: [] as TimelineDensityResponse["buckets"] })),
    ])
      .then(([dashRes, densRes]) => {
        if (cancelled) return;
        setData(dashRes);
        setDensity(densRes.buckets || []);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : "Error cargando dashboard del caso");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeCase.case_id, retryKey]);

  const copySha = (sha: string) => {
    if (!sha) return;
    navigator.clipboard?.writeText(sha);
    setCopiedHash(sha);
    setTimeout(() => setCopiedHash(""), 1600);
  };

  if (loading && !data) {
    return <div className="p-8 text-xs text-[#6B7280]">Cargando portada pericial del caso...</div>;
  }

  if (error) {
    return (
      <div className="p-4 rounded-lg border border-red-200 bg-red-50 text-xs text-red-800 flex items-center justify-between gap-4">
        <span>No se pudo cargar la portada del caso: {error}</span>
        <button
          onClick={() => setRetryKey((k) => k + 1)}
          className="px-3 py-1.5 rounded bg-white border border-red-300 text-red-800 font-semibold hover:bg-red-100 shrink-0"
        >
          Reintentar
        </button>
      </div>
    );
  }

  if (!data) return null;

  const { case_info, evidences, categories_summary, alerts, audit_log } = data;
  const deletedCat = categories_summary.find((c) => c.name === "Archivos Eliminados");
  const deletedCount = deletedCat ? deletedCat.count : 0;
  const maxCatCount = Math.max(1, ...categories_summary.map((c) => c.count));

  return (
    <div className="space-y-5">
      {/* BLOQUE 1 — Tarjetas de Evidencias y Sistema Operativo Detectado */}
      <section className="space-y-2.5">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-bold uppercase tracking-wider text-[#6B7280]">
            Evidencias y Perfil del Sistema Operativo ({evidences.length})
          </h2>
          <span className="text-xs text-[#6B7280]">
            Expediente: <strong className="text-[#111827]">{case_info.case_code} · {case_info.title}</strong>
          </span>
        </div>

        {evidences.map((ev) => (
          <div
            key={ev.evidence_id}
            className="bg-white border border-[#E5E7EB] rounded-lg p-4 shadow-sm space-y-3"
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="w-11 h-11 rounded-lg bg-[#F3F4F6] border border-[#E5E7EB] flex items-center justify-center shrink-0">
                  <OsIcon osFamily={ev.os_family} />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-base font-bold text-[#111827]">{ev.os_label}</span>
                    {ev.os_version && (
                      <span className="text-xs font-mono px-2 py-0.5 rounded bg-[#EFF6FF] text-[#0B3DBA] border border-blue-200">
                        {ev.os_version}
                      </span>
                    )}
                    {ev.filesystem && (
                      <span className="text-xs font-semibold px-2 py-0.5 rounded bg-[#F3F4F6] text-[#374151] border border-[#E5E7EB]">
                        FS: {ev.filesystem}
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-[#6B7280] mt-0.5 flex flex-wrap items-center gap-3">
                    <span className="font-mono text-[#111827]">{ev.filename}</span>
                    <span>{formatBytes(ev.size_bytes)}</span>
                    {ev.hostname && <span>Host: <strong>{ev.hostname}</strong></span>}
                    {ev.architecture && <span>Arch: {ev.architecture}</span>}
                    {ev.timezone && <span>TZ: {ev.timezone}</span>}
                    {ev.last_activity_madrid && <span>Últ. actividad: {ev.last_activity_madrid}</span>}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 text-xs bg-[#F9FAFB] border border-[#E5E7EB] rounded px-2.5 py-1.5">
                <span className="text-[#6B7280] font-semibold">SHA-256:</span>
                <span className="font-mono text-[#111827]">
                  {ev.sha256 ? `${ev.sha256.slice(0, 16)}...${ev.sha256.slice(-8)}` : "Pendiente"}
                </span>
                {ev.sha256 && (
                  <button
                    onClick={() => copySha(ev.sha256)}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-white border border-[#D1D5DB] hover:bg-[#F3F4F6] text-[11px] text-[#374151]"
                  >
                    <Copy className="w-3 h-3" />
                    {copiedHash === ev.sha256 ? "Copiado" : "Copiar"}
                  </button>
                )}
              </div>
            </div>

            {ev.users.length > 0 && (
              <div className="pt-2 border-t border-[#F3F4F6] flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-semibold text-[#6B7280] mr-1 flex items-center gap-1">
                  <User className="w-3.5 h-3.5" /> Usuarios detectados:
                </span>
                {ev.users.map((u) => {
                  const style =
                    u.kind === "deleted"
                      ? "bg-amber-50 text-amber-800 border-amber-300 hover:bg-amber-100"
                      : u.kind === "system"
                        ? "bg-[#F3F4F6] text-[#6B7280] border-[#E5E7EB] hover:bg-gray-200"
                        : "bg-[#EFF6FF] text-[#0B3DBA] border-blue-200 hover:bg-blue-100";
                  return (
                    <button
                      key={u.name}
                      onClick={() => onOpenConnections?.(u.name)}
                      className={`text-xs font-medium px-2 py-0.5 rounded-full border transition ${style}`}
                      title={`Ver ${u.name} en Conexiones${u.last_seen_madrid ? ` · Últ. actividad: ${u.last_seen_madrid}` : ""}`}
                    >
                      {u.name}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        ))}
      </section>

      {/* BLOQUE 2 — 4 KPIs Reales Clicables */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <button
          onClick={() => onOpenExplorer?.({})}
          className="text-left bg-white border border-[#E5E7EB] hover:border-[#0B3DBA] rounded-lg p-4 transition"
        >
          <div className="flex items-center justify-between text-xs text-[#6B7280]">
            <span>Total Artefactos</span>
            <Database className="w-4 h-4 text-[#0B3DBA]" />
          </div>
          <div className="text-2xl font-bold font-mono text-[#111827] mt-2">
            {case_info.total_artifacts.toLocaleString("es-ES")}
          </div>
        </button>

        <button
          onClick={() => onOpenExplorer?.({ highSev: true })}
          className={`text-left bg-white rounded-lg p-4 transition border ${
            case_info.critical_high_alerts_count > 0
              ? "border-rose-300 hover:border-rose-500"
              : "border-[#E5E7EB] hover:border-[#0B3DBA]"
          }`}
        >
          <div
            className={`flex items-center justify-between text-xs ${
              case_info.critical_high_alerts_count > 0 ? "text-rose-600 font-semibold" : "text-[#6B7280]"
            }`}
          >
            <span>Alertas Altas / Críticas</span>
            <AlertTriangle
              className={`w-4 h-4 ${case_info.critical_high_alerts_count > 0 ? "text-rose-600" : "text-[#6B7280]"}`}
            />
          </div>
          <div
            className={`text-2xl font-bold font-mono mt-2 ${
              case_info.critical_high_alerts_count > 0 ? "text-rose-600" : "text-[#111827]"
            }`}
          >
            {case_info.critical_high_alerts_count}
          </div>
        </button>

        <button
          onClick={() => onOpenBookmarks?.()}
          className="text-left bg-white border border-[#E5E7EB] hover:border-[#0B3DBA] rounded-lg p-4 transition"
        >
          <div className="flex items-center justify-between text-xs text-[#6B7280]">
            <span>Marcadores del Perito</span>
            <Bookmark className="w-4 h-4 text-[#0B3DBA]" />
          </div>
          <div className="text-2xl font-bold font-mono text-[#0B3DBA] mt-2">{case_info.bookmarked_count}</div>
        </button>

        <button
          onClick={() => onOpenExplorer?.({ category: "Archivos Eliminados" })}
          className="text-left bg-white border border-[#E5E7EB] hover:border-orange-400 rounded-lg p-4 transition"
        >
          <div className="flex items-center justify-between text-xs text-[#6B7280]">
            <span>Archivos Eliminados</span>
            <Trash2 className="w-4 h-4 text-orange-500" />
          </div>
          <div className="text-2xl font-bold font-mono text-orange-600 mt-2">{deletedCount}</div>
        </button>
      </section>

      {/* BLOQUE 3 — Desglose por Categorías (Izquierda) + Alertas Deduplicadas (Derecha) */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#111827]">Resumen de Artefactos por Categoría</h3>
            <span className="text-[11px] text-[#6B7280]">Clic para abrir en Explorador</span>
          </div>
          <div className="space-y-2">
            {categories_summary.map((cat) => {
              const pct = Math.max(2, Math.round((cat.count / maxCatCount) * 100));
              return (
                <button
                  key={cat.key}
                  onClick={() => onOpenExplorer?.({ category: cat.name })}
                  className="w-full text-left p-2 rounded border border-[#F3F4F6] hover:border-[#0B3DBA] hover:bg-[#F9FAFB] transition space-y-1"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#111827]">{cat.name}</span>
                    <span className="font-mono font-bold text-[#0B3DBA]">
                      {cat.count.toLocaleString("es-ES")}
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-[#F3F4F6] rounded-full overflow-hidden">
                    <div className="h-full bg-[#0B3DBA] rounded-full" style={{ width: `${pct}%` }} />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-5 bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3 max-h-[420px] overflow-y-auto">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#111827] flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-rose-600" />
              Alertas de Correlación ({alerts.length})
            </h3>
            <span className="text-[10px] text-[#6B7280]">Deduplicadas</span>
          </div>

          {alerts.length === 0 ? (
            <div className="text-xs text-[#6B7280] py-8 text-center">No hay alertas registradas en este caso.</div>
          ) : (
            <div className="space-y-2">
              {alerts.map((a) => {
                const badge =
                  a.severity === "CRITICAL" || a.severity === "HIGH"
                    ? "bg-rose-50 text-rose-700 border-rose-200"
                    : a.severity === "MEDIUM"
                      ? "bg-amber-50 text-amber-800 border-amber-200"
                      : "bg-[#F3F4F6] text-[#374151] border-[#E5E7EB]";
                return (
                  <div key={a.id} className="p-2.5 rounded border border-[#E5E7EB] bg-[#F9FAFB] text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className={`font-mono font-bold text-[10px] px-1.5 py-0.5 rounded border ${badge}`}>
                        {a.severity}
                      </span>
                      <span className="text-[10px] text-[#6B7280]">{a.first_seen_madrid}</span>
                    </div>
                    <div className="font-semibold text-[#111827]">{a.title}</div>
                    <div className="text-[#4B5563] text-[11px]">{a.description}</div>
                    <div className="flex items-center justify-between pt-0.5">
                      {a.occurrences > 1 ? (
                        <span className="text-[10px] text-[#6B7280]">{a.occurrences} ocurrencias agrupadas</span>
                      ) : (
                        <span />
                      )}
                      <button
                        onClick={() => onOpenExplorer?.({ highSev: true })}
                        className="text-[11px] font-medium text-[#0B3DBA] hover:underline"
                      >
                        Inspeccionar eventos →
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* BLOQUE 4 — Densidad Temporal Real + Audit Log UNE 71505 */}
      <section className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#111827]">Densidad Temporal Real (Sin Ruido de Sistema)</h3>
          <span className="text-[11px] text-[#6B7280]">Clic en una barra para abrir Línea de Tiempo</span>
        </div>
        <div className="h-52">
          {density.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-[#6B7280]">
              Sin eventos temporales válidos.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={density}
                onClick={(state) => {
                  const payload = state?.activePayload?.[0]?.payload as TimelineDensityResponse["buckets"][number] | undefined;
                  if (payload && onOpenTimeline) {
                    onOpenTimeline({ startUtc: payload.start_utc, endUtc: payload.end_utc });
                  }
                }}
              >
                <XAxis dataKey="bucket" stroke="#64748b" fontSize={10} />
                <YAxis stroke="#64748b" fontSize={10} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#ffffff", borderColor: "#E5E7EB", fontSize: "12px" }}
                />
                <Bar dataKey="count" name="Eventos" fill="#0B3DBA" radius={[3, 3, 0, 0]} className="cursor-pointer" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </section>

      <section className="bg-white border border-[#E5E7EB] rounded-lg overflow-hidden">
        <button
          onClick={() => setAuditOpen((v) => !v)}
          className="w-full px-4 py-2.5 bg-[#F9FAFB] flex items-center justify-between text-xs font-bold text-[#111827] hover:bg-[#F3F4F6]"
        >
          <span>Registro Forense UNE 71505 (Últimas {audit_log.length} acciones)</span>
          {auditOpen ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>
        {auditOpen && (
          <div className="overflow-x-auto border-t border-[#E5E7EB]">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F9FAFB] text-[#6B7280] border-b border-[#E5E7EB]">
                <tr>
                  <th className="px-3 py-2">Fecha (Madrid)</th>
                  <th className="px-3 py-2">Actor</th>
                  <th className="px-3 py-2">Módulo</th>
                  <th className="px-3 py-2">Acción</th>
                  <th className="px-3 py-2">Estado</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F3F4F6]">
                {audit_log.map((row) => (
                  <tr key={row.id}>
                    <td className="px-3 py-1.5 font-mono text-[11px]">{row.timestamp_madrid}</td>
                    <td className="px-3 py-1.5">{row.actor}</td>
                    <td className="px-3 py-1.5 font-mono">{row.module}</td>
                    <td className="px-3 py-1.5">{row.action}</td>
                    <td className="px-3 py-1.5">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                          row.status === "error" ? "bg-red-50 text-red-700" : "bg-emerald-50 text-emerald-700"
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
