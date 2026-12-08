import React, { useEffect, useState } from "react";
import { ArrowUp, File, Folder, HardDrive } from "lucide-react";
import { CaseItem, DashboardEvidenceItem, FilesystemEntry, api } from "../api/client";
import { HexViewer } from "../components/HexViewer";

interface FileSystemViewProps {
  activeCase: CaseItem;
}

export const FileSystemView: React.FC<FileSystemViewProps> = ({ activeCase }) => {
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState<string>("");
  const [currentPath, setCurrentPath] = useState<string>("/");
  const [entries, setEntries] = useState<FilesystemEntry[]>([]);
  const [sourceMode, setSourceMode] = useState<string>("extracted");
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => {
      const evs = d.evidences || [];
      setEvidences(evs);
      if (evs.length > 0 && !selectedEvidence) {
        setSelectedEvidence(evs[0].evidence_id);
      }
    }).catch(() => {});
  }, [activeCase.case_id]);

  useEffect(() => {
    if (!selectedEvidence) return;
    let cancelled = false;
    setLoading(true);
    setError("");
    api
      .getFilesystemTree(activeCase.case_id, selectedEvidence, currentPath)
      .then((res) => {
        if (cancelled) return;
        setEntries(res.entries);
        setSourceMode(res.source_mode);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Error leyendo sistema de archivos");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeCase.case_id, selectedEvidence, currentPath]);

  const goUp = () => {
    if (currentPath === "/") return;
    const parts = currentPath.split("/").filter(Boolean);
    parts.pop();
    setCurrentPath(parts.length ? `/${parts.join("/")}` : "/");
  };

  const dirs = entries.filter((e) => e.type === "dir");

  return (
    <div className="h-[calc(100vh-140px)] min-h-[540px] flex flex-col gap-3">
      <div className="bg-white border border-[#E5E7EB] rounded-lg px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <HardDrive className="w-4 h-4 text-[#0B3DBA]" />
          <span className="font-bold text-[#111827]">Sistema de Archivos + Hex</span>
          <select
            value={selectedEvidence}
            onChange={(e) => { setSelectedEvidence(e.target.value); setCurrentPath("/"); setSelectedFile(""); }}
            className="px-2 py-1 rounded bg-[#EFF6FF] border border-blue-200 text-[#0B3DBA] font-medium"
          >
            {evidences.map((ev) => (
              <option key={ev.evidence_id} value={ev.evidence_id}>
                [{ev.os_family}] {ev.filename} ({ev.evidence_id})
              </option>
            ))}
          </select>
        </div>
        <div className="flex items-center gap-2">
          <button
            disabled={currentPath === "/"}
            onClick={goUp}
            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#D1D5DB] bg-[#F9FAFB] disabled:opacity-40"
          >
            <ArrowUp className="w-3.5 h-3.5" /> Subir
          </button>
          <span className="font-mono text-[#374151] bg-[#F3F4F6] px-2 py-1 rounded">{currentPath}</span>
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-[#EFF6FF] text-[#0B3DBA]">{sourceMode}</span>
        </div>
      </div>

      <div className="flex-1 min-h-0 flex gap-3">
        {/* Árbol izquierdo de carpetas */}
        <aside className="w-60 shrink-0 bg-white border border-[#E5E7EB] rounded-lg overflow-y-auto p-2 space-y-0.5 text-xs">
          <div className="px-2 py-1 text-[10px] font-bold uppercase text-[#6B7280]">Carpetas ({dirs.length})</div>
          {dirs.map((d) => (
            <button
              key={d.path}
              onClick={() => { setCurrentPath(d.path); setSelectedFile(""); }}
              className="w-full text-left px-2 py-1.5 rounded hover:bg-[#EFF6FF] flex items-center gap-2 text-[#111827]"
            >
              <Folder className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span className="truncate">{d.name}</span>
            </button>
          ))}
          {dirs.length === 0 && <div className="p-2 text-[#9CA3AF]">Sin subcarpetas</div>}
        </aside>

        {/* Centro + Visor Hex inferior */}
        <div className="flex-1 min-w-0 flex flex-col gap-3">
          <div className="h-1/2 bg-white border border-[#E5E7EB] rounded-lg overflow-auto">
            {loading && <div className="p-4 text-xs text-[#6B7280]">Cargando directorio...</div>}
            {error && <div className="p-4 text-xs text-red-700">{error}</div>}
            {!loading && !error && (
              <table className="w-full text-left text-xs border-collapse">
                <thead className="bg-[#F9FAFB] sticky top-0 border-b border-[#E5E7EB] text-[11px] text-[#6B7280]">
                  <tr>
                    <th className="px-3 py-2">Nombre</th>
                    <th className="px-3 py-2">Tipo</th>
                    <th className="px-3 py-2">Tamaño</th>
                    <th className="px-3 py-2">Modificado (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F3F4F6]">
                  {entries.map((ent) => (
                    <tr
                      key={ent.path}
                      onClick={() => {
                        if (ent.type === "dir") {
                          setCurrentPath(ent.path);
                          setSelectedFile("");
                        } else {
                          setSelectedFile(ent.path);
                        }
                      }}
                      className={`cursor-pointer hover:bg-[#F9FAFB] ${selectedFile === ent.path ? "bg-[#EFF6FF]" : ""}`}
                    >
                      <td className="px-3 py-1.5 flex items-center gap-2 font-medium text-[#111827]">
                        {ent.type === "dir" ? (
                          <Folder className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                        ) : (
                          <File className="w-3.5 h-3.5 text-[#6B7280] shrink-0" />
                        )}
                        <span className="truncate">{ent.name}</span>
                      </td>
                      <td className="px-3 py-1.5 text-[#6B7280]">{ent.type === "dir" ? "Carpeta" : ent.extension || "Archivo"}</td>
                      <td className="px-3 py-1.5 font-mono text-[#374151]">{ent.type === "dir" ? "—" : `${ent.size.toLocaleString()} B`}</td>
                      <td className="px-3 py-1.5 font-mono text-[11px] text-[#6B7280]">{ent.modified_utc || "N/D"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="h-1/2 border border-[#E5E7EB] rounded-lg overflow-hidden">
            <HexViewer caseId={activeCase.case_id} evidenceId={selectedEvidence} filePath={selectedFile} />
          </div>
        </div>
      </div>
    </div>
  );
};
