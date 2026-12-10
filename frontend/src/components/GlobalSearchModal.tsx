import React, { useEffect, useMemo, useRef, useState } from "react";
import { Bookmark, Clock, FileSearch, HardDrive, Loader2, Mail, Search, X } from "lucide-react";
import { api, GlobalSearchHit, GlobalSearchResponse } from "../api/client";

interface GlobalSearchModalProps {
  caseId: string;
  open: boolean;
  onClose: () => void;
  onSelectHit: (hit: GlobalSearchHit, query: string) => void;
}

const SECTION_META: {
  key: keyof GlobalSearchResponse["groups"];
  label: string;
  icon: React.ReactNode;
}[] = [
  { key: "artifacts", label: "Artefactos", icon: <FileSearch className="w-3.5 h-3.5 text-[#0B3DBA]" /> },
  { key: "emails", label: "Correos", icon: <Mail className="w-3.5 h-3.5 text-emerald-600" /> },
  { key: "timeline", label: "Timeline", icon: <Clock className="w-3.5 h-3.5 text-amber-600" /> },
  { key: "bookmarks", label: "Marcadores", icon: <Bookmark className="w-3.5 h-3.5 text-indigo-600" /> },
  { key: "evidences", label: "Evidencias", icon: <HardDrive className="w-3.5 h-3.5 text-slate-600" /> },
];

export const GlobalSearchModal: React.FC<GlobalSearchModalProps> = ({
  caseId,
  open,
  onClose,
  onSelectHit,
}) => {
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<GlobalSearchResponse | null>(null);
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setTimeout(() => inputRef.current?.focus(), 20);
    } else {
      setQuery("");
      setResult(null);
      setActiveIdx(0);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const clean = query.trim();
    if (!clean) {
      setResult(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    const timer = window.setTimeout(async () => {
      try {
        const res = await api.globalSearch(caseId, clean, 10);
        if (!cancelled) {
          setResult(res);
          setActiveIdx(0);
        }
      } catch {
        if (!cancelled) setResult(null);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }, 200);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [caseId, query, open]);

  const flatHits = useMemo(() => {
    if (!result) return [];
    const list: GlobalSearchHit[] = [];
    SECTION_META.forEach((sec) => {
      list.push(...(result.groups[sec.key] || []));
    });
    return list;
  }, [result]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown" && flatHits.length > 0) {
        e.preventDefault();
        setActiveIdx((prev) => (prev + 1) % flatHits.length);
      } else if (e.key === "ArrowUp" && flatHits.length > 0) {
        e.preventDefault();
        setActiveIdx((prev) => (prev - 1 + flatHits.length) % flatHits.length);
      } else if (e.key === "Enter" && flatHits[activeIdx]) {
        e.preventDefault();
        onSelectHit(flatHits[activeIdx], query.trim());
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, flatHits, activeIdx, query, onClose, onSelectHit]);

  if (!open) return null;

  let runningIndex = -1;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/45 flex items-start justify-center pt-16 px-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-2xl bg-white border border-[#E5E7EB] rounded-xl shadow-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[#E5E7EB] flex items-center gap-2.5">
          <Search className="w-4 h-4 text-[#0B3DBA] shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Buscar en artefactos, correos, timeline, marcadores y evidencias (rutas, IPs, hashes)..."
            className="flex-1 text-sm text-[#111827] bg-transparent outline-none"
          />
          {loading && <Loader2 className="w-4 h-4 animate-spin text-[#0B3DBA]" />}
          <span className="text-[10px] font-mono text-[#6B7280] bg-[#F3F4F6] border border-[#E5E7EB] rounded px-1.5 py-0.5">
            ESC
          </span>
          <button onClick={onClose} className="text-[#6B7280] hover:text-[#111827]">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[62vh] overflow-y-auto divide-y divide-[#F3F4F6]">
          {!query.trim() && (
            <div className="p-6 text-center text-xs text-[#6B7280]">
              Escribe cualquier término (ej. <span className="font-mono">C:\Windows\System32</span>, <span className="font-mono">user@dominio.es</span>, hash SHA-256 o IP). Usa <span className="font-mono">↑/↓</span> y <span className="font-mono">Enter</span> para saltar directo.
            </div>
          )}

          {query.trim() && result && result.total_count === 0 && !loading && (
            <div className="p-6 text-center text-xs text-[#6B7280]">
              Sin coincidencias para <span className="font-mono font-semibold">"{result.query}"</span>.
            </div>
          )}

          {result &&
            SECTION_META.map((sec) => {
              const items = result.groups[sec.key] || [];
              if (items.length === 0) return null;
              return (
                <div key={sec.key} className="py-1.5">
                  <div className="px-4 py-1 flex items-center justify-between text-[11px] font-bold uppercase tracking-wide text-[#4B5563] bg-[#F9FAFB]">
                    <span className="inline-flex items-center gap-1.5">
                      {sec.icon} {sec.label}
                    </span>
                    <span className="font-mono text-[#6B7280]">{items.length}</span>
                  </div>
                  {items.map((hit) => {
                    runningIndex += 1;
                    const idx = runningIndex;
                    const isActive = idx === activeIdx;
                    return (
                      <button
                        key={`${sec.key}-${hit.id}-${idx}`}
                        type="button"
                        onMouseEnter={() => setActiveIdx(idx)}
                        onClick={() => {
                          onSelectHit(hit, query.trim());
                          onClose();
                        }}
                        className={`w-full text-left px-4 py-2 transition-colors ${
                          isActive ? "bg-[#EFF6FF]" : "hover:bg-[#F9FAFB]"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-semibold text-[#111827] truncate">{hit.title}</span>
                          {hit.timestamp_utc && (
                            <span className="font-mono text-[10px] text-[#6B7280] shrink-0">
                              {hit.timestamp_utc.slice(0, 19).replace("T", " ")}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-[#4B5563] truncate font-mono">{hit.subtitle}</div>
                        {hit.snippet && hit.snippet !== hit.subtitle && (
                          <div className="text-[11px] text-[#6B7280] truncate">{hit.snippet}</div>
                        )}
                      </button>
                    );
                  })}
                </div>
              );
            })}
        </div>

        {result && (
          <div className="px-4 py-2 bg-[#F9FAFB] border-t border-[#E5E7EB] flex items-center justify-between text-[11px] text-[#6B7280]">
            <span>Total coincidencias: <strong>{result.total_count}</strong></span>
            <span className="font-mono">↑↓ navegar · Enter abrir · Esc cerrar</span>
          </div>
        )}
      </div>
    </div>
  );
};
