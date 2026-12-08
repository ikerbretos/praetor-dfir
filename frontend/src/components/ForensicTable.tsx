import React, { useState } from "react";
import { Bookmark, ChevronLeft, ChevronRight, Search, X } from "lucide-react";
import { ArtifactItem } from "../api/client";

interface ForensicTableProps {
  items: ArtifactItem[];
  total: number;
  page: number;
  pageSize: number;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onPageChange: (p: number) => void;
  onBookmark: (item: ArtifactItem) => void;
}

const SEV_BADGE: Record<string, string> = {
  critical: "bg-rose-500/20 text-rose-400 border-rose-500/40",
  high: "bg-orange-500/20 text-orange-400 border-orange-500/40",
  medium: "bg-amber-500/20 text-[#0B3DBA] border-amber-500/40",
  info: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
};

export const ForensicTable: React.FC<ForensicTableProps> = ({
  items,
  total,
  page,
  pageSize,
  searchQuery,
  onSearchChange,
  onPageChange,
  onBookmark,
}) => {
  const [selected, setSelected] = useState<ArtifactItem | null>(null);
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="relative bg-white border border-[#E5E7EB] rounded-lg overflow-hidden">
      <div className="p-3 border-b border-[#E5E7EB] flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-[#6B7280] absolute left-3 top-2.5" />
          <input
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Búsqueda instantánea FTS5 (rutas, nombres, usuarios, resumen)..."
            className="w-full bg-white border border-[#E5E7EB] rounded-md pl-9 pr-3 py-1.5 text-sm text-[#111827] focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div className="text-xs text-[#6B7280] font-mono">
          {total} registros | Pág. {page} / {totalPages}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#F9FAFB] text-[#6B7280] uppercase font-mono border-b border-[#E5E7EB]">
            <tr>
              <th className="p-2.5">UTC</th>
              <th className="p-2.5">Módulo</th>
              <th className="p-2.5">Sev.</th>
              <th className="p-2.5">Artefacto / Ruta</th>
              <th className="p-2.5">Resumen</th>
              <th className="p-2.5 text-right">Acción</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E5E7EB]">
            {items.map((item) => (
              <tr
                key={item.id}
                onClick={() => setSelected(item)}
                className="hover:bg-[#F9FAFB] cursor-pointer transition-colors"
              >
                <td className="p-2.5 font-mono text-[#4B5563] whitespace-nowrap">{item.timestamp_utc || "N/D"}</td>
                <td className="p-2.5 font-mono text-[#0B3DBA]">{item.source_module}</td>
                <td className="p-2.5">
                  <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase font-semibold ${SEV_BADGE[item.severity] || SEV_BADGE.info}`}>
                    {item.severity}
                  </span>
                </td>
                <td className="p-2.5 font-mono text-[#111827] max-w-xs truncate">{item.path || item.name}</td>
                <td className="p-2.5 text-[#4B5563] max-w-md truncate">{item.summary}</td>
                <td className="p-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                  <button
                    onClick={() => onBookmark(item)}
                    title="Marcar evidencia (Bookmark)"
                    className="p-1.5 rounded hover:bg-amber-500/20 text-[#0B3DBA] transition-colors"
                  >
                    <Bookmark className="w-4 h-4" />
                  </button>
                </td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={6} className="p-8 text-center text-[#6B7280]">
                  No se encontraron artefactos con los filtros actuales.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div className="p-2.5 border-t border-[#E5E7EB] flex items-center justify-end gap-2">
        <button
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          className="px-2.5 py-1 rounded bg-white border border-[#E5E7EB] text-xs disabled:opacity-40 hover:border-cyan-500"
        >
          <ChevronLeft className="w-4 h-4" />
        </button>
        <button
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
          className="px-2.5 py-1 rounded bg-white border border-[#E5E7EB] text-xs disabled:opacity-40 hover:border-cyan-500"
        >
          <ChevronRight className="w-4 h-4" />
        </button>
      </div>

      {selected && (
        <div className="fixed inset-y-0 right-0 w-full max-w-lg bg-white border-l border-[#E5E7EB] shadow-2xl z-50 flex flex-col">
          <div className="p-4 border-b border-[#E5E7EB] flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-[#0B3DBA] font-mono">{selected.artifact_type}</h3>
              <p className="text-xs text-[#6B7280]">{selected.name}</p>
            </div>
            <button onClick={() => setSelected(null)} className="p-1 text-[#6B7280] hover:text-white">
              <X className="w-5 h-5" />
            </button>
          </div>
          <div className="p-4 overflow-y-auto flex-1 space-y-3 text-xs">
            <div className="font-mono bg-white p-3 rounded border border-[#E5E7EB] space-y-1">
              <div><span className="text-[#6B7280]">UTC:</span> {selected.timestamp_utc || "N/D"}</div>
              <div><span className="text-[#6B7280]">Ruta:</span> {selected.path || "N/D"}</div>
              <div><span className="text-[#6B7280]">Usuario:</span> {selected.user || "N/D"}</div>
              <div><span className="text-[#6B7280]">Host:</span> {selected.host || "N/D"}</div>
            </div>
            <div>
              <div className="text-[#6B7280] mb-1 font-semibold">Detalle JSON Completo</div>
              <pre className="bg-white p-3 rounded border border-[#E5E7EB] font-mono text-[11px] text-emerald-300 overflow-x-auto">
                {(() => {
                  try { return JSON.stringify(JSON.parse(selected.raw_json), null, 2); }
                  catch { return selected.raw_json; }
                })()}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

