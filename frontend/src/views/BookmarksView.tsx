import React, { useEffect, useState } from "react";
import { Save, Trash2 } from "lucide-react";
import { api, BookmarkItem, CaseItem } from "../api/client";

export const BookmarksView: React.FC<{ activeCase: CaseItem }> = ({ activeCase }) => {
  const [bookmarks, setBookmarks] = useState<BookmarkItem[]>([]);
  const [notesMap, setNotesMap] = useState<Record<number, string>>({});

  const load = async () => {
    const data = await api.listBookmarks(activeCase.case_id);
    setBookmarks(data);
    const map: Record<number, string> = {};
    data.forEach((b) => { map[b.id] = b.notes; });
    setNotesMap(map);
  };

  useEffect(() => { load(); }, [activeCase.case_id]);

  const handleSave = async (id: number) => {
    await api.updateBookmark(activeCase.case_id, id, { notes: notesMap[id] || "", examiner: activeCase.examiner });
    await load();
  };

  const handleDelete = async (id: number) => {
    await api.deleteBookmark(activeCase.case_id, id);
    await load();
  };

  return (
    <div className="space-y-4">
      <h1 className="text-lg font-bold text-[#111827]">Marcadores del Perito ({bookmarks.length})</h1>
      <div className="space-y-3">
        {bookmarks.map((b) => (
          <div key={b.id} className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-2">
            <div className="flex items-center justify-between">
              <div>
                <span className="font-mono text-xs text-[#0B3DBA] mr-2">[{b.target_type} #{b.target_id}]</span>
                <span className="text-sm font-semibold text-[#111827]">{b.title}</span>
              </div>
              <button onClick={() => handleDelete(b.id)} className="text-rose-400 hover:text-rose-300 p-1">
                <Trash2 className="w-4 h-4" />
              </button>
            </div>
            <textarea
              value={notesMap[b.id] ?? b.notes}
              onChange={(e) => setNotesMap({ ...notesMap, [b.id]: e.target.value })}
              className="w-full bg-white border border-[#E5E7EB] rounded p-2 text-xs text-[#111827] h-20"
            />
            <div className="flex justify-end">
              <button
                onClick={() => handleSave(b.id)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white"
              >
                <Save className="w-3.5 h-3.5" /> Guardar Nota Pericial
              </button>
            </div>
          </div>
        ))}
        {bookmarks.length === 0 && (
          <div className="bg-white border border-[#E5E7EB] rounded-lg p-8 text-center text-xs text-[#6B7280]">
            No hay marcadores todavía. Marca evidencias desde el Explorador de Artefactos.
          </div>
        )}
      </div>
    </div>
  );
};

