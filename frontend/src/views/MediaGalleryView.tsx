import React, { useEffect, useState } from "react";
import { Bookmark, Image as ImageIcon, MapPin, X } from "lucide-react";
import { CaseItem, DashboardEvidenceItem, MediaItem, MediaMetadataResponse, api } from "../api/client";

export const MediaGalleryView: React.FC<{ activeCase: CaseItem }> = ({ activeCase }) => {
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState("all");
  const [mediaType, setMediaType] = useState("all");
  const [items, setItems] = useState<MediaItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);

  const [activeItem, setActiveItem] = useState<MediaItem | null>(null);
  const [meta, setMeta] = useState<MediaMetadataResponse | null>(null);
  const [bookmarked, setBookmarked] = useState(false);

  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => setEvidences(d.evidences || [])).catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    setLoading(true);
    api
      .listMedia(activeCase.case_id, { evidence_id: selectedEvidence, media_type: mediaType, limit: 60, offset: 0 })
      .then((res) => {
        setItems(res.items);
        setTotal(res.total);
      })
      .catch(() => {
        setItems([]);
        setTotal(0);
      })
      .finally(() => setLoading(false));
  }, [activeCase.case_id, selectedEvidence, mediaType]);

  const openLightbox = (it: MediaItem) => {
    setActiveItem(it);
    setMeta(null);
    setBookmarked(false);
    api.getMediaMetadata(activeCase.case_id, it.evidence_id, it.path).then(setMeta).catch(() => {});
  };

  const handleBookmark = async () => {
    if (!activeItem) return;
    try {
      await api.createBookmark(activeCase.case_id, {
        target_type: "media",
        target_id: `${activeItem.evidence_id}:${activeItem.path}`,
        title: `Multimedia: ${activeItem.name}`,
        notes: `Ruta: ${activeItem.path}${meta?.gps ? ` | GPS: ${meta.gps.lat}, ${meta.gps.lon}` : ""}`,
        tags: "media,exif",
      });
      setBookmarked(true);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-white border border-[#E5E7EB] rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <ImageIcon className="w-4 h-4 text-[#0B3DBA]" />
          <span className="font-bold text-[#111827]">Galería Multimedia ({total})</span>
          <select
            value={selectedEvidence}
            onChange={(e) => setSelectedEvidence(e.target.value)}
            className="px-2 py-1 rounded bg-[#EFF6FF] border border-blue-200 text-[#0B3DBA] font-medium"
          >
            <option value="all">Todas las evidencias</option>
            {evidences.map((ev) => (
              <option key={ev.evidence_id} value={ev.evidence_id}>
                [{ev.os_family}] {ev.filename} ({ev.evidence_id})
              </option>
            ))}
          </select>
        </div>

        <select
          value={mediaType}
          onChange={(e) => setMediaType(e.target.value)}
          className="px-2 py-1 rounded bg-[#F9FAFB] border border-[#D1D5DB] text-[#374151]"
        >
          <option value="all">Todos los formatos</option>
          <option value="image">Imágenes</option>
          <option value="video">Vídeos</option>
        </select>
      </div>

      {loading && <div className="text-xs text-[#6B7280] p-4">Cargando archivos multimedia...</div>}
      {!loading && items.length === 0 && (
        <div className="bg-white border border-[#E5E7EB] rounded-lg p-8 text-center text-xs text-[#6B7280]">
          No se encontraron archivos multimedia en el almacenamiento extraído de esta evidencia.
        </div>
      )}

      <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
        {items.map((it) => {
          const thumbUrl = `/api/cases/${activeCase.case_id}/media/thumbnail?evidence_id=${encodeURIComponent(it.evidence_id)}&path=${encodeURIComponent(it.path)}`;
          return (
            <button
              key={`${it.evidence_id}-${it.path}`}
              onClick={() => openLightbox(it)}
              className="bg-white border border-[#E5E7EB] hover:border-[#0B3DBA] rounded-lg overflow-hidden text-left transition flex flex-col"
            >
              <div className="aspect-square bg-[#F3F4F6] overflow-hidden flex items-center justify-center">
                <img src={thumbUrl} alt={it.name} loading="lazy" className="w-full h-full object-cover" />
              </div>
              <div className="p-2 text-[11px]">
                <div className="font-semibold text-[#111827] truncate" title={it.name}>{it.name}</div>
                <div className="text-[#6B7280]">{(it.size_bytes / 1024).toFixed(1)} KB</div>
              </div>
            </button>
          );
        })}
      </div>

      {activeItem && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-6">
          <div className="bg-white rounded-lg max-w-4xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-xl">
            <div className="px-4 py-2.5 border-b border-[#E5E7EB] flex items-center justify-between">
              <div className="font-bold text-sm text-[#111827] truncate">{activeItem.name}</div>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleBookmark}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs font-medium border ${
                    bookmarked ? "bg-[#0B3DBA] text-white border-[#0B3DBA]" : "bg-white border-[#D1D5DB]"
                  }`}
                >
                  <Bookmark className="w-3.5 h-3.5" /> {bookmarked ? "Marcado" : "Marcar"}
                </button>
                <button onClick={() => setActiveItem(null)} className="p-1 text-[#6B7280] hover:text-[#111827]">
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-12 overflow-hidden">
              <div className="md:col-span-7 bg-[#111827] flex items-center justify-center p-4 overflow-auto">
                <img
                  src={`/api/cases/${activeCase.case_id}/media/raw?evidence_id=${encodeURIComponent(activeItem.evidence_id)}&path=${encodeURIComponent(activeItem.path)}`}
                  alt={activeItem.name}
                  className="max-h-[68vh] object-contain"
                />
              </div>

              <div className="md:col-span-5 p-4 overflow-y-auto text-xs space-y-3 border-l border-[#E5E7EB]">
                <div className="font-bold text-[#111827] uppercase tracking-wider text-[11px]">Metadatos EXIF / GPS</div>
                {!meta ? (
                  <div className="text-[#6B7280]">Extrayendo metadatos...</div>
                ) : (
                  <div className="space-y-2">
                    <div><strong>Ruta:</strong> <span className="font-mono break-all">{meta.path}</span></div>
                    <div><strong>Dimensiones:</strong> {meta.width && meta.height ? `${meta.width} × ${meta.height}` : "N/D"}</div>
                    <div><strong>SHA-256:</strong> <span className="font-mono text-[10px] break-all">{meta.sha256}</span></div>
                    {meta.gps && (
                      <div className="p-2 rounded bg-emerald-50 border border-emerald-200 text-emerald-800 flex items-center gap-1.5">
                        <MapPin className="w-4 h-4 shrink-0" />
                        <span>GPS: {meta.gps.lat}, {meta.gps.lon}</span>
                      </div>
                    )}
                    <div className="pt-2 border-t border-[#E5E7EB] space-y-1">
                      {Object.entries(meta.exif).slice(0, 20).map(([k, v]) => (
                        <div key={k} className="flex justify-between gap-2">
                          <span className="text-[#6B7280] font-medium">{k}</span>
                          <span className="font-mono text-[#111827] text-right truncate max-w-[180px]" title={v}>{v}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
