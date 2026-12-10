import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eraser,
  FolderPlus,
  Loader2,
  Mail,
  Play,
  SearchCode,
  Sparkles,
  Terminal,
} from "lucide-react";
import {
  AnalysisStatusResponse,
  AnalysisTaskEvent,
  api,
  CaseItem,
  EvidenceItem,
  inferEvidenceType,
  isEmailEvidence,
  ModuleRunStateItem,
  PluginStatus,
} from "../api/client";

interface ModulesViewProps {
  activeCase: CaseItem;
  onOpenExplorer?: () => void;
  onOpenEmails?: () => void;
}

function nowHms(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

type ToolMetaInfo = {
  install_hint: string;
  installed: boolean;
  can_install: boolean;
  supported_host_os: string[];
  supported_target_os: string[];
};

const PROFILE_DEFS: { key: "windows" | "linux" | "macos" | "email"; label: string }[] = [
  { key: "windows", label: "Análisis Completo Windows" },
  { key: "linux", label: "Análisis Completo Linux" },
  { key: "macos", label: "Análisis Completo macOS" },
  { key: "email", label: "Análisis de Correo" },
];

export const ModulesView: React.FC<ModulesViewProps> = ({
  activeCase,
  onOpenExplorer,
  onOpenEmails,
}) => {
  const [modules, setModules] = useState<PluginStatus[]>([]);
  const [toolsMeta, setToolsMeta] = useState<Record<string, ToolMetaInfo>>({});
  const [evidences, setEvidences] = useState<EvidenceItem[]>([]);
  const [selectedEvId, setSelectedEvId] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [detectedOs, setDetectedOs] = useState<string>("unknown");
  const [detectedOsLabel, setDetectedOsLabel] = useState<string>("");
  const [activeProfileKey, setActiveProfileKey] = useState<string>("");
  const [missingProfileIds, setMissingProfileIds] = useState<string[]>([]);
  const [installingMissing, setInstallingMissing] = useState(false);
  const [missingInstallStep, setMissingInstallStep] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const [liveTask, setLiveTask] = useState<AnalysisStatusResponse | null>(null);
  const [eventsLog, setEventsLog] = useState<AnalysisTaskEvent[]>([]);
  const activeTaskIdRef = useRef<string>("");

  const refreshModulesCatalog = useCallback(async () => {
    const [mods, st] = await Promise.all([api.listModules(), api.getToolsStatus()]);
    setModules(mods);
    const tMap: Record<string, ToolMetaInfo> = {};
    st.tools.forEach((t) => {
      tMap[t.module_id] = {
        install_hint: t.install_hint,
        installed: t.installed,
        can_install: Boolean(t.can_install),
        supported_host_os: t.supported_host_os || ["windows", "linux", "macos"],
        supported_target_os: t.supported_target_os || ["any"],
      };
    });
    setToolsMeta(tMap);
    return { mods, st, tMap };
  }, []);

  const applyQuickProfile = useCallback(
    async (profileKey: "windows" | "linux" | "macos" | "email", metaOverride?: Record<string, ToolMetaInfo>) => {
      setErrorMsg("");
      setActiveProfileKey(profileKey);
      const rec = await api.getRecommendedModules(profileKey);
      const targetIds = rec.recommended_modules || [];
      const map = metaOverride || toolsMeta;
      const ready: string[] = [];
      const missing: string[] = [];
      targetIds.forEach((id) => {
        const tm = map[id];
        const mod = modules.find((m) => m.module_id === id);
        const isInstalled = tm ? tm.installed : Boolean(mod?.is_available);
        if (isInstalled) {
          ready.push(id);
        } else if (tm?.can_install) {
          missing.push(id);
        }
      });
      setSelected(ready);
      setMissingProfileIds(missing);
    },
    [modules, toolsMeta],
  );

  const loadEvidences = async (): Promise<EvidenceItem[]> => {
    const evs = await api.listEvidences(activeCase.case_id);
    setEvidences(evs);
    if (evs.length > 0 && !selectedEvId) {
      setSelectedEvId(evs[0].evidence_id);
      if (isEmailEvidence(evs[0])) {
        setSelected(["email_parser"]);
        setMissingProfileIds([]);
      }
    }
    return evs;
  };

  useEffect(() => {
    let cancelled = false;
    Promise.all([api.listModules(), api.getToolsStatus(), api.getCaseStats(activeCase.case_id), api.listEvidences(activeCase.case_id)]).then(([mods, st, stats, evs]) => {
      if (cancelled) return;
      setModules(mods);
      setEvidences(evs);
      const tMap: Record<string, ToolMetaInfo> = {};
      st.tools.forEach((t) => {
        tMap[t.module_id] = {
          install_hint: t.install_hint,
          installed: t.installed,
          can_install: Boolean(t.can_install),
          supported_host_os: t.supported_host_os || ["windows", "linux", "macos"],
          supported_target_os: t.supported_target_os || ["any"],
        };
      });
      setToolsMeta(tMap);
      const activeEv = evs.find((e) => e.evidence_id === selectedEvId) || evs[0];
      if (!selectedEvId && evs.length > 0) {
        setSelectedEvId(evs[0].evidence_id);
      }
      const tos = (stats.target_os || "unknown").toLowerCase();
      setDetectedOs(tos);
      setDetectedOsLabel(stats.os_label || "");
      if (isEmailEvidence(activeEv)) {
        setSelected(["email_parser"]);
        setActiveProfileKey("email");
        setMissingProfileIds([]);
        return;
      }
      if (tos === "windows" || tos === "linux" || tos === "macos") {
        const compat = st.tools
          .filter((t) => t.installed && (t.supported_target_os.includes("any") || t.supported_target_os.includes(tos)))
          .map((t) => t.module_id);
        setSelected(compat);
      }
    }).catch(() => {
      api.listModules().then((mods) => { if (!cancelled) setModules(mods); }).catch(() => {});
      loadEvidences().catch(() => {});
    });

    api.getAnalysisStatus(activeCase.case_id).then((st) => {
      if (!cancelled && st.status !== "idle") {
        activeTaskIdRef.current = st.task_id || "";
        setLiveTask(st);
        if (st.events?.length) setEventsLog(st.events);
      }
    }).catch(() => {});

    return () => { cancelled = true; };
  }, [activeCase.case_id]);

  // WebSocket por caso con sincronización de snapshot
  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/cases/${activeCase.case_id}`);
    ws.onmessage = (ev) => {
      try {
        const payload = JSON.parse(ev.data) as {
          type?: string;
          task_id?: string;
          status_snapshot?: AnalysisStatusResponse;
          event?: AnalysisTaskEvent;
          module_id?: string;
          module_name?: string;
        };
        if (payload.task_id && activeTaskIdRef.current && payload.task_id !== activeTaskIdRef.current) {
          return;
        }
        if (payload.status_snapshot) {
          setLiveTask(payload.status_snapshot);
          if (payload.status_snapshot.events?.length) {
            setEventsLog(payload.status_snapshot.events);
          }
          if (payload.status_snapshot.status !== "running") {
            setSubmitting(false);
          }
          return;
        }
        if (payload.event) {
          setEventsLog((prev) => [...prev.slice(-199), payload.event!]);
        }
        if (payload.type === "module_started" && payload.module_id) {
          setLiveTask((prev) => {
            if (!prev) return prev;
            const prevMod = prev.module_states[payload.module_id!];
            return {
              ...prev,
              current_module: payload.module_id!,
              current_module_name: payload.module_name || prevMod?.name || payload.module_id!,
              module_states: prevMod
                ? { ...prev.module_states, [payload.module_id!]: { ...prevMod, status: "running" } }
                : prev.module_states,
            };
          });
        }
      } catch {
        // Ignorar mensajes no JSON
      }
    };
    return () => ws.close();
  }, [activeCase.case_id]);

  // Polling ligero de respaldo mientras una tarea esté corriendo (evita pérdida de eventos rápidos < 1s)
  useEffect(() => {
    if (!submitting && liveTask?.status !== "running") {
      return;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const st = await api.getAnalysisStatus(activeCase.case_id);
        if (cancelled) return;
        if (!activeTaskIdRef.current || !st.task_id || st.task_id === activeTaskIdRef.current) {
          setLiveTask(st);
          if (st.events?.length) setEventsLog(st.events);
          if (st.status === "completed" || st.status === "error") {
            setSubmitting(false);
          }
        }
      } catch {
        // Ignorar fallo puntual de polling
      }
    };
    const timer = window.setInterval(poll, 500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeCase.case_id, submitting, liveTask?.status]);

  const toggle = (id: string) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleAddEvidence = async () => {
    setErrorMsg("");
    const res = await api.pickPath("file");
    if (!res.path) return;
    const parts = res.path.split(/[\\/]/);
    const fname = parts[parts.length - 1] || "Evidencia";
    const evType = inferEvidenceType(res.path, false);
    const created = await api.registerEvidence(activeCase.case_id, {
      name: fname,
      source_path: res.path,
      evidence_type: evType,
      actor: activeCase.examiner,
    });
    const evs = await api.listEvidences(activeCase.case_id);
    setEvidences(evs);
    setSelectedEvId(created.evidence_id);
    if (isEmailEvidence(created)) {
      setSelected(["email_parser"]);
    }
  };

  const runSelected = async (ids: string[]) => {
    setErrorMsg("");
    const ev = evidences.find((e) => e.evidence_id === selectedEvId);
    if (!ev) {
      setErrorMsg("Selecciona o añade una evidencia antes de ejecutar módulos.");
      return;
    }
    if (ids.length === 0) {
      setErrorMsg("Marca al menos un módulo para ejecutar.");
      return;
    }

    const initialStates: Record<string, ModuleRunStateItem> = {};
    ids.forEach((id) => {
      const mod = modules.find((m) => m.module_id === id);
      initialStates[id] = {
        module_id: id,
        name: mod?.name || id,
        status: "queued",
        records_ingested: 0,
        elapsed_seconds: 0,
        error_message: "",
        skip_reason: "",
      };
    });

    const startEv: AnalysisTaskEvent = {
      timestamp: nowHms(),
      level: "info",
      message: `Lanzando ${ids.length} módulo(s) sobre ${ev.name}...`,
    };
    activeTaskIdRef.current = "";
    setSubmitting(true);
    setEventsLog([startEv]);
    setLiveTask({
      case_id: activeCase.case_id,
      task_id: "",
      status: "running",
      current_module: "",
      current_module_name: "",
      completed_modules: 0,
      total_modules: ids.length,
      total_artifacts: 0,
      started_at: new Date().toISOString(),
      elapsed_seconds: 0,
      message: `Iniciando ejecución (0/${ids.length})...`,
      error_detail: "",
      module_states: initialStates,
      events: [startEv],
    });

    try {
      const resp = await api.runModules(activeCase.case_id, {
        evidence_id: ev.evidence_id,
        evidence_path: ev.source_path,
        selected_modules: ids,
        actor: activeCase.examiner,
      });
      activeTaskIdRef.current = resp.task_id || "";
      const snap = await api.getAnalysisStatus(activeCase.case_id);
      if (!activeTaskIdRef.current || snap.task_id === activeTaskIdRef.current) {
        setLiveTask(snap);
        if (snap.events?.length) setEventsLog(snap.events);
        if (snap.status === "completed" || snap.status === "error") {
          setSubmitting(false);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrorMsg(msg);
      setSubmitting(false);
      setLiveTask((prev) => (prev ? { ...prev, status: "error", error_detail: msg, message: msg } : null));
    }
  };

  const installMissingProfileModules = async () => {
    if (missingProfileIds.length === 0 || installingMissing) return;
    setErrorMsg("");
    try {
      const res = await api.installModulesBatch(missingProfileIds);
      if (res.status === "already_running") {
        setMissingInstallStep("Ya hay una instalación en curso...");
      } else {
        setMissingInstallStep(`Instalando ${res.total} módulos del perfil...`);
      }
      setInstallingMissing(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    if (!installingMissing) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const st = await api.getInstallStatus();
        if (cancelled) return;
        setMissingInstallStep(st.step || "Instalando módulos del perfil...");
        if (!st.running) {
          setInstallingMissing(false);
          const { tMap } = await refreshModulesCatalog();
          if (activeProfileKey === "windows" || activeProfileKey === "linux" || activeProfileKey === "macos" || activeProfileKey === "email") {
            await applyQuickProfile(activeProfileKey, tMap);
          }
        }
      } catch {
        // Ignorar fallo puntual de polling
      }
    }, 900);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [installingMissing, activeProfileKey, applyQuickProfile, refreshModulesCatalog]);

  const isRunning = submitting || liveTask?.status === "running";
  const totalMods = liveTask?.total_modules || 0;
  const doneMods = liveTask?.completed_modules || 0;
  const progressPct = totalMods > 0 ? Math.min(100, Math.round((doneMods / totalMods) * 100)) : 0;
  const moduleStatesList = liveTask ? Object.values(liveTask.module_states || {}) : [];
  const hasEmailModule = moduleStatesList.some((m) => m.module_id === "email_parser");

  return (
    <div className="space-y-5">
      <div className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#F3F4F6]">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-bold uppercase tracking-wide text-[#4B5563] mr-1">Perfiles de Análisis Rápido:</span>
            {PROFILE_DEFS.map((prof) => (
              <button
                key={prof.key}
                type="button"
                disabled={isRunning}
                onClick={() => applyQuickProfile(prof.key)}
                className={`px-2.5 py-1 rounded text-xs font-semibold border transition-colors ${
                  activeProfileKey === prof.key
                    ? "bg-[#0B3DBA] text-white border-[#0B3DBA]"
                    : "bg-[#F9FAFB] hover:bg-[#EFF6FF] text-[#111827] border-[#D1D5DB]"
                }`}
              >
                {prof.label}
              </button>
            ))}
            <button
              type="button"
              disabled={isRunning}
              onClick={() => {
                setSelected([]);
                setActiveProfileKey("");
                setMissingProfileIds([]);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs font-medium border border-[#D1D5DB] text-[#6B7280] hover:text-[#111827] bg-white"
            >
              <Eraser className="w-3.5 h-3.5" /> Limpiar selección
            </button>
          </div>
          {(detectedOs === "windows" || detectedOs === "linux" || detectedOs === "macos") && (
            <div className="flex items-center gap-2">
              <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-semibold">
                <Sparkles className="w-3.5 h-3.5" />
                SO detectado: {detectedOs === "windows" ? "Windows" : detectedOs === "linux" ? "Linux" : "macOS"}
                {detectedOsLabel ? ` (${detectedOsLabel})` : ""}
              </span>
              <button
                type="button"
                disabled={isRunning}
                onClick={() => applyQuickProfile(detectedOs as "windows" | "linux" | "macos")}
                className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold"
              >
                Aplicar perfil recomendado
              </button>
            </div>
          )}
        </div>
        {missingProfileIds.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded bg-amber-50 border border-amber-200 text-xs text-amber-900">
            <span>
              <strong>{missingProfileIds.length} módulos del perfil seleccionado</strong> aún no están instalados ({missingProfileIds.join(", ")}). Puedes ejecutar los {selected.length} ya disponibles o instalarlos ahora:
            </span>
            <button
              type="button"
              disabled={installingMissing || isRunning}
              onClick={installMissingProfileModules}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-amber-600 hover:bg-amber-700 disabled:opacity-50 text-white font-semibold"
            >
              {installingMissing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
              {installingMissing ? (missingInstallStep || "Instalando...") : `Instalar faltantes del perfil (${missingProfileIds.length})`}
            </button>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedEvId}
            onChange={(e) => {
              const nextId = e.target.value;
              setSelectedEvId(nextId);
              const picked = evidences.find((ev) => ev.evidence_id === nextId);
              if (isEmailEvidence(picked)) {
                setSelected(["email_parser"]);
              }
            }}
            disabled={isRunning}
            className="flex-1 min-w-[260px] bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 text-xs font-mono text-[#111827] disabled:opacity-60"
          >
            {evidences.length === 0 && <option value="">-- Sin evidencias registradas en el caso --</option>}
            {evidences.map((ev) => (
              <option key={ev.evidence_id} value={ev.evidence_id}>
                {ev.name} ({ev.evidence_type}) — {ev.source_path}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleAddEvidence}
            disabled={isRunning}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-white hover:bg-[#EFF6FF] text-[#0B3DBA] border border-[#0B3DBA] text-xs font-semibold disabled:opacity-50"
          >
            <FolderPlus className="w-4 h-4" /> + Añadir evidencia
          </button>
          <button
            type="button"
            onClick={() => runSelected(selected)}
            disabled={selected.length === 0 || isRunning}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] disabled:opacity-50 text-xs font-semibold text-white"
          >
            {isRunning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
            {isRunning ? "Ejecutando..." : `Ejecutar (${selected.length})`}
          </button>
        </div>
        {errorMsg && <div className="text-xs font-medium text-rose-600 bg-rose-50 border border-rose-200 rounded px-3 py-2">{errorMsg}</div>}
      </div>

      {liveTask && liveTask.status !== "idle" && (
        <div className="bg-white border border-[#E5E7EB] rounded-lg p-4 space-y-3 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#111827]">
              {liveTask.status === "running" && <Loader2 className="w-4 h-4 animate-spin text-[#0B3DBA]" />}
              {liveTask.status === "completed" && <CheckCircle2 className="w-4 h-4 text-emerald-600" />}
              {liveTask.status === "error" && <AlertTriangle className="w-4 h-4 text-rose-600" />}
              <span>
                {liveTask.status === "running"
                  ? `En ejecución${liveTask.current_module_name ? `: ${liveTask.current_module_name}` : "..."}`
                  : liveTask.status === "completed"
                    ? "Ejecución finalizada"
                    : "Ejecución finalizada con errores"}
              </span>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono text-[#4B5563]">
              <span>Módulos: {doneMods}/{totalMods}</span>
              <span>Artefactos: {liveTask.total_artifacts}</span>
              <span>Tiempo: {liveTask.elapsed_seconds.toFixed(1)}s</span>
            </div>
          </div>

          <div className="w-full h-2 bg-[#EFF6FF] rounded overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${
                liveTask.status === "error"
                  ? "bg-rose-600"
                  : liveTask.status === "completed"
                    ? "bg-emerald-600"
                    : "bg-[#0B3DBA]"
              }`}
              style={{ width: `${liveTask.status === "completed" ? 100 : Math.max(6, progressPct)}%` }}
            />
          </div>

          {moduleStatesList.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {moduleStatesList.map((ms) => {
                let cls = "bg-[#F3F4F6] text-[#4B5563] border-[#E5E7EB]";
                let label = "En cola";
                if (ms.status === "running") {
                  cls = "bg-[#EFF6FF] text-[#0B3DBA] border-blue-300";
                  label = "Ejecutando...";
                } else if (ms.status === "completed") {
                  cls = "bg-emerald-50 text-emerald-700 border-emerald-200";
                  label = `Completado · ${ms.records_ingested} artefactos`;
                } else if (ms.status === "skipped") {
                  cls = "bg-amber-50 text-amber-700 border-amber-200";
                  label = "Omitido";
                } else if (ms.status === "error") {
                  cls = "bg-rose-50 text-rose-700 border-rose-200";
                  label = "Error";
                }
                return (
                  <span
                    key={ms.module_id}
                    title={ms.error_message || ms.skip_reason || ms.name}
                    className={`inline-flex items-center gap-1.5 px-2 py-1 rounded border text-[11px] font-mono ${cls}`}
                  >
                    <span className="font-sans font-semibold">{ms.name}</span>
                    <span>· {label}</span>
                  </span>
                );
              })}
            </div>
          )}

          {liveTask.status === "completed" && (
            <div className="flex flex-wrap items-center justify-between gap-2 bg-emerald-50 border border-emerald-200 rounded px-3 py-2 text-xs text-emerald-900">
              <span>
                <strong>Ejecución finalizada:</strong> {liveTask.total_artifacts} artefacto(s) extraídos en{" "}
                <span className="font-mono">{liveTask.elapsed_seconds.toFixed(1)}s</span>.
              </span>
              <div className="flex flex-wrap gap-2">
                {onOpenExplorer && (
                  <button
                    type="button"
                    onClick={onOpenExplorer}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-semibold"
                  >
                    <SearchCode className="w-3.5 h-3.5" /> Ver en Explorador
                  </button>
                )}
                {onOpenEmails && hasEmailModule && (
                  <button
                    type="button"
                    onClick={onOpenEmails}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white border border-emerald-300 hover:bg-emerald-100 text-emerald-800 font-semibold"
                  >
                    <Mail className="w-3.5 h-3.5" /> Abrir Visor de Correo
                  </button>
                )}
              </div>
            </div>
          )}

          {liveTask.status === "error" && (
            <div className="bg-rose-50 border border-rose-200 rounded px-3 py-2 text-xs text-rose-800">
              <strong>Error durante la ejecución:</strong> {liveTask.error_detail || liveTask.message}
            </div>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {modules.map((m) => {
          const isSel = selected.includes(m.module_id);
          return (
            <div
              key={m.module_id}
              onClick={() => toggle(m.module_id)}
              className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                isSel ? "bg-[#EFF6FF] border-[#0B3DBA]" : "bg-white border-[#E5E7EB] hover:border-blue-300"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#111827]">{m.name}</span>
                <span className={`w-2 h-2 rounded-full ${m.is_available ? "bg-emerald-500" : "bg-rose-500"}`} />
              </div>
              <div className="text-[10px] font-mono text-[#0B3DBA] mt-0.5 uppercase">{m.category}</div>
              <div className="text-[11px] text-[#6B7280] mt-1 line-clamp-2">{m.description}</div>
              {!m.is_available && toolsMeta[m.module_id] && (
                <div className="mt-2 pt-1.5 border-t border-[#F3F4F6] text-[10px] text-amber-800 bg-amber-50/70 rounded px-2 py-1 space-y-0.5">
                  <div className="font-semibold">No instalado — Cómo configurar:</div>
                  <div>{toolsMeta[m.module_id].install_hint || "Instálalo desde Configuración → Módulos Forenses."}</div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <div className="bg-[#111827] border border-[#E5E7EB] rounded-lg p-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-blue-400 mb-2">
          <Terminal className="w-4 h-4" /> Consola de Progreso en Tiempo Real (WebSocket)
        </div>
        <div className="h-44 overflow-y-auto font-mono text-[11px] space-y-1">
          {eventsLog.map((ev, i) => {
            const color =
              ev.level === "error"
                ? "text-rose-400"
                : ev.level === "warn"
                  ? "text-amber-300"
                  : "text-emerald-400";
            return (
              <div key={i} className={color}>
                [{ev.timestamp}] {ev.message}
              </div>
            );
          })}
          {eventsLog.length === 0 && <div className="text-slate-500">Esperando ejecución de módulos...</div>}
        </div>
      </div>
    </div>
  );
};
