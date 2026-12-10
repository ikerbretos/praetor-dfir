import React, { useEffect, useState } from "react";
import { Bookmark, ChevronLeft, ChevronRight, Copy, FileText, Binary, Info } from "lucide-react";
import { FilesystemHexResponse, api } from "../api/client";

interface HexViewerProps {
  caseId: string;
  evidenceId: string;
  filePath: string;
  partitionIndex?: number | null;
  vssIndex?: number | null;
}

export const HexViewer: React.FC<HexViewerProps> = ({ caseId, evidenceId, filePath, partitionIndex, vssIndex }) => {
  const [tab, setTab] = useState<"hex" | "strings" | "meta">("hex");
  const [offset, setOffset] = useState(0);
  const [chunkLen, setChunkLen] = useState(4096);
  const [data, setData] = useState<FilesystemHexResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [bookmarked, setBookmarked] = useState(false);

  useEffect(() => {
    setOffset(0);
    setBookmarked(false);
  }, [filePath, evidenceId]);

  useEffect(() => {
    if (!filePath || !evidenceId) return;
    let cancelled = false;
    setLoading(true);
    setError("");
    api
      .getFilesystemHex(caseId, evidenceId, filePath, offset, chunkLen, partitionIndex, vssIndex)
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "No disponible para lectura hexadecimal");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, evidenceId, filePath, offset, chunkLen, partitionIndex, vssIndex]);

  const handleBookmark = async () => {
    if (!data) return;
    try {
      await api.createBookmark(caseId, {
        target_type: "file",
        target_id: `${evidenceId}:${data.path}`,
        title: `Archivo ${data.name}`,
        notes: `Ruta: ${data.path} | SHA-256: ${data.sha256}`,
        tags: "filesystem,hex",
      });
      setBookmarked(true);
    } catch {
      // ignore
    }
  };

  if (!filePath) {
    return (
      <div className="h-full flex items-center justify-center text-xs text-[#6B7280] p-4">
        Selecciona un archivo para inspeccionar su contenido hexadecimal, strings y hash SHA-256.
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col bg-white">
      <div className="px-3 py-2 border-b border-[#E5E7EB] bg-[#F9FAFB] flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-1">
          <button
            onClick={() => setTab("hex")}
            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded font-medium ${
              tab === "hex" ? "bg-[#0B3DBA] text-white" : "bg-white border border-[#E5E7EB] text-[#374151]"
            }`}
          >
            <Binary className="w-3.5 h-3.5" /> Hex / ASCII
          </button>
          <button
            onClick={() => setTab("strings")}
            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded font-medium ${
              tab === "strings" ? "bg-[#0B3DBA] text-white" : "bg-white border border-[#E5E7EB] text-[#374151]"
            }`}
          >
            <FileText className="w-3.5 h-3.5" /> Texto / Strings ({data?.strings.length || 0})
          </button>
          <button
            onClick={() => setTab("meta")}
            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded font-medium ${
              tab === "meta" ? "bg-[#0B3DBA] text-white" : "bg-white border border-[#E5E7EB] text-[#374151]"
            }`}
          >
            <Info className="w-3.5 h-3.5" /> Metadatos
          </button>
        </div>

        <div className="flex items-center gap-2">
          {data && (
            <>
              <select
                value={chunkLen}
                onChange={(e) => { setChunkLen(Number(e.target.value)); setOffset(0); }}
                className="px-2 py-1 rounded border border-[#D1D5DB] bg-white text-[11px]"
              >
                <option value={4096}>4 KB</option>
                <option value={8192}>8 KB</option>
                <option value={16384}>16 KB</option>
              </select>
              <button
                disabled={offset <= 0}
                onClick={() => setOffset((o) => Math.max(0, o - chunkLen))}
                className="p-1 rounded border border-[#D1D5DB] bg-white disabled:opacity-40"
                title="Bloque anterior"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="font-mono text-[11px] text-[#4B5563]">
                {offset.toLocaleString()}–{Math.min(data.total_size, offset + data.length).toLocaleString()} / {data.total_size.toLocaleString()} B
              </span>
              <button
                disabled={offset + data.length >= data.total_size}
                onClick={() => setOffset((o) => o + chunkLen)}
                className="p-1 rounded border border-[#D1D5DB] bg-white disabled:opacity-40"
                title="Bloque siguiente"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={handleBookmark}
                className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-medium border ${
                  bookmarked ? "bg-[#0B3DBA] text-white border-[#0B3DBA]" : "bg-white border-[#D1D5DB] text-[#111827]"
                }`}
              >
                <Bookmark className="w-3 h-3" /> {bookmarked ? "Marcado" : "Marcador"}
              </button>
            </>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-auto p-3">
        {loading && <div className="text-xs text-[#6B7280]">Leyendo bloque hexadecimal...</div>}
        {error && <div className="text-xs text-red-700 bg-red-50 border border-red-200 rounded p-2">{error}</div>}
        {!loading && !error && data && tab === "hex" && (
          <div className="font-mono text-[11px] leading-5 space-y-0.5">
            {data.hex_lines.map((ln) => (
              <div key={ln.offset} className="grid grid-cols-[80px_1fr_160px] gap-3 hover:bg-[#F3F4F6] px-1 rounded">
                <span className="text-[#0B3DBA] select-none">{ln.offset}</span>
                <span className="text-[#111827] whitespace-pre">{ln.hex}</span>
                <span className="text-[#6B7280] border-l border-[#E5E7EB] pl-2 whitespace-pre">{ln.ascii}</span>
              </div>
            ))}
          </div>
        )}
        {!loading && !error && data && tab === "strings" && (
          <div className="font-mono text-[11px] space-y-1 text-[#111827]">
            {data.strings.length === 0 ? (
              <div className="text-[#6B7280]">No se detectaron cadenas ASCII legibles en este bloque.</div>
            ) : (
              data.strings.map((s, idx) => (
                <div key={idx} className="px-2 py-0.5 bg-[#F9FAFB] rounded border border-[#F3F4F6] break-all">
                  {s}
                </div>
              ))
            )}
          </div>
        )}
        {!loading && !error && data && tab === "meta" && (
          <div className="text-xs space-y-2">
            <div><strong>Nombre:</strong> <span className="font-mono">{data.name}</span></div>
            <div><strong>Ruta lógica:</strong> <span className="font-mono break-all">{data.path}</span></div>
            <div><strong>Tamaño:</strong> {data.total_size.toLocaleString()} bytes</div>
            <div><strong>Modificado (UTC):</strong> {data.modified_utc || "N/D"}</div>
            <div className="flex items-center gap-2">
              <strong>SHA-256 ({data.sha256_scope}):</strong>
              <span className="font-mono text-[11px] break-all">{data.sha256}</span>
              <button
                onClick={() => { navigator.clipboard?.writeText(data.sha256); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-[#D1D5DB] text-[11px]"
              >
                <Copy className="w-3 h-3" /> {copied ? "Copiado" : "Copiar"}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
