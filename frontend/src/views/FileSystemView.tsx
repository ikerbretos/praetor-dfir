import React, { useCallback, useEffect, useState } from "react";
import { ArrowUp, Download, File, Folder, HardDrive, History, KeyRound, Lock, Unlock, X } from "lucide-react";
import {
  CaseItem,
  DashboardEvidenceItem,
  FilesystemEntry,
  FilesystemPartitionItem,
  VssSnapshotItem,
  api,
} from "../api/client";
import { HexViewer } from "../components/HexViewer";

interface FileSystemViewProps {
  activeCase: CaseItem;
}

export const FileSystemView: React.FC<FileSystemViewProps> = ({ activeCase }) => {
  const [evidences, setEvidences] = useState<DashboardEvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState<string>("");
  const [partitions, setPartitions] = useState<FilesystemPartitionItem[]>([]);
  const [selectedPartition, setSelectedPartition] = useState<number | null>(null);
  const [vssSnapshots, setVssSnapshots] = useState<VssSnapshotItem[]>([]);
  const [selectedVss, setSelectedVss] = useState<number | null>(null);

  const [currentPath, setCurrentPath] = useState<string>("/");
  const [entries, setEntries] = useState<FilesystemEntry[]>([]);
  const [sourceMode, setSourceMode] = useState<string>("extracted");
  const [selectedFile, setSelectedFile] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [unlockModalPart, setUnlockModalPart] = useState<FilesystemPartitionItem | null>(null);
  const [recoveryKey, setRecoveryKey] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [unlockError, setUnlockError] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);

  useEffect(() => {
    api.getCaseDashboard(activeCase.case_id).then((d) => {
      const evs = d.evidences || [];
      setEvidences(evs);
      if (evs.length > 0 && !selectedEvidence) {
        setSelectedEvidence(evs[0].evidence_id);
      }
    }).catch(() => {});
  }, [activeCase.case_id]);

  const loadPartitionsAndVss = useCallback(async () => {
    if (!selectedEvidence) return;
    try {
      const pRes = await api.getFilesystemPartitions(activeCase.case_id, selectedEvidence);
      setPartitions(pRes.partitions || []);
      const activeIdx =
        selectedPartition !== null
          ? selectedPartition
          : (pRes.partitions?.[0]?.partition_index ?? 0);
      if (selectedPartition === null && pRes.partitions.length > 0) {
        setSelectedPartition(activeIdx);
      }
      if (pRes.is_image) {
        const vRes = await api.listVssSnapshots(activeCase.case_id, selectedEvidence, activeIdx);
        setVssSnapshots(vRes.snapshots || []);
      } else {
        setVssSnapshots([]);
      }
    } catch {
      setPartitions([]);
      setVssSnapshots([]);
    }
  }, [activeCase.case_id, selectedEvidence, selectedPartition]);

  useEffect(() => {
    loadPartitionsAndVss();
  }, [loadPartitionsAndVss, refreshTick]);

  useEffect(() => {
    if (!selectedEvidence) return;
    let cancelled = false;
    setLoading(true);
    setError("");
    api
      .getFilesystemTree(activeCase.case_id, selectedEvidence, currentPath, selectedPartition, selectedVss)
      .then((res) => {
        if (cancelled) return;
        setEntries(res.entries);
        setSourceMode(res.source_mode);
      })
      .catch((err) => {
        if (!cancelled) {
          setEntries([]);
          setError(err instanceof Error ? err.message : "Error leyendo sistema de archivos");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeCase.case_id, selectedEvidence, currentPath, selectedPartition, selectedVss, refreshTick]);

  const goUp = () => {
    if (currentPath === "/") return;
    const parts = currentPath.split("/").filter(Boolean);
    parts.pop();
    setCurrentPath(parts.length ? `/${parts.join("/")}` : "/");
  };

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockModalPart || !recoveryKey.trim()) return;
    setUnlocking(true);
    setUnlockError("");
    try {
      await api.unlockBitlockerPartition(activeCase.case_id, {
        evidence_id: selectedEvidence,
        partition_index: unlockModalPart.partition_index,
        recovery_key: recoveryKey.trim(),
        actor: activeCase.examiner,
      });
      setSelectedPartition(unlockModalPart.partition_index);
      setUnlockModalPart(null);
      setRecoveryKey("");
      setCurrentPath("/");
      setSelectedFile("");
      setRefreshTick((t) => t + 1);
    } catch (err) {
      setUnlockError(err instanceof Error ? err.message : "Error desbloqueando volumen BitLocker");
    } finally {
      setUnlocking(false);
    }
  };

  const dirs = entries.filter((e) => e.type === "dir");
  const downloadQuery = new URLSearchParams({
    evidence_id: selectedEvidence,
    path: selectedFile,
    ...(selectedPartition !== null ? { partition_index: String(selectedPartition) } : {}),
    ...(selectedVss !== null ? { vss_index: String(selectedVss) } : {}),
  }).toString();

  return (
    <div className="h-[calc(100vh-140px)] min-h-[540px] flex flex-col gap-3">
      <div className="bg-white border border-[#E5E7EB] rounded-lg px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <HardDrive className="w-4 h-4 text-[#0B3DBA]" />
          <span className="font-bold text-[#111827]">Sistema de Archivos + Hex</span>
          <select
            value={selectedEvidence}
            onChange={(e) => {
              setSelectedEvidence(e.target.value);
              setSelectedPartition(null);
              setSelectedVss(null);
              setCurrentPath("/");
              setSelectedFile("");
            }}
            className="px-2 py-1 rounded bg-[#EFF6FF] border border-blue-200 text-[#0B3DBA] font-medium"
          >
            {evidences.map((ev) => (
              <option key={ev.evidence_id} value={ev.evidence_id}>
                [{ev.os_family}] {ev.filename} ({ev.evidence_id})
              </option>
            ))}
          </select>

          {partitions.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {partitions.map((pt) => {
                const isActive = selectedPartition === pt.partition_index;
                return (
                  <div key={pt.partition_index} className="inline-flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedPartition(pt.partition_index);
                        setSelectedVss(null);
                        setCurrentPath("/");
                        setSelectedFile("");
                      }}
                      className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[11px] font-mono ${
                        isActive
                          ? "bg-[#0B3DBA] text-white border-[#0B3DBA]"
                          : "bg-[#F9FAFB] text-[#374151] border-[#D1D5DB]"
                      }`}
                    >
                      {pt.encrypted && !pt.unlocked && <Lock className="w-3 h-3 text-amber-400" />}
                      {pt.encrypted && pt.unlocked && <Unlock className="w-3 h-3 text-emerald-400" />}
                      <span>P{pt.partition_index} · {pt.fs_label}</span>
                    </button>
                    {pt.encrypted && !pt.unlocked && (
                      <button
                        type="button"
                        onClick={() => {
                          setUnlockError("");
                          setUnlockModalPart(pt);
                        }}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-amber-600 hover:bg-amber-700 text-white text-[11px] font-semibold"
                      >
                        <KeyRound className="w-3 h-3" /> Desbloquear BitLocker
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {vssSnapshots.length > 0 && (
            <div className="inline-flex items-center gap-1.5 pl-2 border-l border-[#E5E7EB]">
              <History className="w-3.5 h-3.5 text-[#0B3DBA]" />
              <select
                value={selectedVss === null ? "" : String(selectedVss)}
                onChange={(e) => {
                  const val = e.target.value;
                  setSelectedVss(val === "" ? null : Number(val));
                  setCurrentPath("/");
                  setSelectedFile("");
                }}
                className="px-2 py-1 rounded bg-amber-50 border border-amber-200 text-amber-900 font-medium text-[11px]"
              >
                <option value="">Volumen actual</option>
                {vssSnapshots.map((s) => (
                  <option key={s.vss_index} value={s.vss_index}>
                    Shadow Copy #{s.vss_index + 1} — {s.created_madrid}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          {selectedFile && (
            <a
              href={`/api/cases/${activeCase.case_id}/filesystem/download?${downloadQuery}`}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold"
            >
              <Download className="w-3.5 h-3.5" /> Extraer / Descargar
            </a>
          )}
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
            <HexViewer
              caseId={activeCase.case_id}
              evidenceId={selectedEvidence}
              filePath={selectedFile}
              partitionIndex={selectedPartition}
              vssIndex={selectedVss}
            />
          </div>
        </div>
      </div>

      {/* Modal Desbloquear BitLocker */}
      {unlockModalPart && (
        <div className="fixed inset-0 z-50 bg-black/45 flex items-center justify-center p-4">
          <form onSubmit={handleUnlockSubmit} className="bg-white border border-[#E5E7EB] rounded-lg shadow-xl w-full max-w-md p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-2">
              <div className="flex items-center gap-2 text-sm font-bold text-[#111827]">
                <Lock className="w-4 h-4 text-amber-600" />
                Desbloquear BitLocker (Partición #{unlockModalPart.partition_index})
              </div>
              <button type="button" onClick={() => setUnlockModalPart(null)} className="text-[#6B7280]">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-[#4B5563]">
              Introduce la clave de recuperación de 48 dígitos o contraseña. Se mantendrá únicamente en memoria RAM durante la sesión y jamás se guardará en disco ni en el log de auditoría.
            </p>
            <input
              required
              autoFocus
              type="password"
              value={recoveryKey}
              onChange={(e) => setRecoveryKey(e.target.value)}
              placeholder="Ej. 123456-123456-123456-123456-123456-123456-123456-123456"
              className="w-full border border-[#D1D5DB] rounded px-3 py-2 font-mono text-xs"
            />
            {unlockError && <div className="text-rose-700 bg-rose-50 border border-rose-200 rounded px-3 py-1.5">{unlockError}</div>}
            <div className="flex justify-end gap-2 pt-1">
              <button type="button" onClick={() => setUnlockModalPart(null)} className="px-3 py-1.5 rounded border border-[#D1D5DB]">
                Cancelar
              </button>
              <button
                type="submit"
                disabled={unlocking || !recoveryKey.trim()}
                className="px-4 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold disabled:opacity-50"
              >
                {unlocking ? "Desbloqueando..." : "Desbloquear"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
