import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowUpCircle,
  Check,
  Cpu,
  Download,
  Eye,
  EyeOff,
  FolderSearch,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  Sparkles,
} from "lucide-react";
import {
  api,
  BatchInstallProgressEvent,
  ExaminerProfile,
  ModuleInstallProgressEvent,
  ModuleStatusItem,
  SystemUpdateCheckResponse,
} from "../api/client";
import { AddPluginModal } from "../components/AddPluginModal";

type SettingsTab = "profile" | "ai" | "tools" | "plugins";

export const SettingsView: React.FC = () => {
  const [tab, setTab] = useState<SettingsTab>("ai");
  const [modules, setModules] = useState<ModuleStatusItem[]>([]);
  const [modulesLoading, setModulesLoading] = useState(true);
  const [modulesError, setModulesError] = useState("");
  const [toolFilter, setToolFilter] = useState<"windows" | "linux" | "macos" | "any">("windows");
  const [updatesCount, setUpdatesCount] = useState(0);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [installingAll, setInstallingAll] = useState(false);
  const [globalInstallStep, setGlobalInstallStep] = useState("");
  const [globalInstallProgress, setGlobalInstallProgress] = useState(0);
  const [batchSuccessCount, setBatchSuccessCount] = useState(0);
  const [batchErrorCount, setBatchErrorCount] = useState(0);
  const [batchTotalCount, setBatchTotalCount] = useState(0);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [progressByModule, setProgressByModule] = useState<Record<string, ModuleInstallProgressEvent>>({});
  const [systemUpdate, setSystemUpdate] = useState<SystemUpdateCheckResponse | null>(null);

  const [githubToken, setGithubToken] = useState("");
  const [hasGithubToken, setHasGithubToken] = useState(false);
  const [showGithubToken, setShowGithubToken] = useState(false);
  const [showTokenConfig, setShowTokenConfig] = useState(false);
  const [tsaUrl, setTsaUrl] = useState("https://freetsa.org/tsr");

  const [showModal, setShowModal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [savedBadge, setSavedBadge] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const [showApiKey, setShowApiKey] = useState(false);
  const [hasApiKey, setHasApiKey] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [testingAi, setTestingAi] = useState(false);

  const [aiBackend, setAiBackend] = useState("ollama");
  const [aiApiKey, setAiApiKey] = useState("");
  const [aiModel, setAiModel] = useState("qwen2.5:3b");
  const [ggufPath, setGgufPath] = useState("");
  const [ollamaUrl, setOllamaUrl] = useState("http://localhost:11434");
  const [ollamaModels, setOllamaModels] = useState<{ name: string; size_gb: number }[]>([]);

  const [profile, setProfile] = useState<ExaminerProfile>({
    full_name: "", collegiate_number: "", qualification: "", company: "", city: "", email: "",
  });

  const pollTimerRef = useRef<number | null>(null);
  const progressDedupeRef = useRef<Record<string, string>>({});

  const loadModules = useCallback(async (forceCheck = false) => {
    setModulesLoading(true);
    setModulesError("");
    try {
      const res = forceCheck ? await api.checkModuleUpdates() : await api.getModulesStatus();
      setModules(res.modules);
      setUpdatesCount(res.updates_count);
    } catch (err) {
      setModulesError(err instanceof Error ? err.message : String(err));
    } finally {
      setModulesLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    loadModules(false);
    api.checkSystemUpdate().then((res) => { if (!cancelled) setSystemUpdate(res); }).catch(() => {});
    api.getGithubSettings().then((g) => {
      if (!cancelled) {
        setGithubToken(g.github_token || "");
        setHasGithubToken(Boolean(g.has_token));
      }
    }).catch(() => {});
    api.getTsaSettings().then((t) => {
      if (!cancelled && t.tsa_url) setTsaUrl(t.tsa_url);
    }).catch(() => {});
    api.getProfile().then((p) => { if (!cancelled) setProfile(p); }).catch(() => {});
    api.getAiSettings().then((cfg) => {
      if (cancelled) return;
      const prov = cfg.ai_provider || cfg.mode || "ollama";
      const mod = cfg.ai_model || cfg.model_name || "";
      const url = cfg.ai_base_url || cfg.ollama_url || "http://127.0.0.1:11434";
      setAiBackend(prov);
      setAiModel(mod);
      setOllamaUrl(url);
      setAiApiKey(cfg.ai_api_key || "");
      setHasApiKey(Boolean(cfg.has_api_key));
      setGgufPath(cfg.gguf_path || "");
      if (prov === "ollama") {
        api.getOllamaModels(url).then((r) => {
          if (!cancelled && r.ok) {
            setOllamaModels(r.models);
            if (!mod && r.models.length > 0) setAiModel(r.models[0].name);
          }
        }).catch(() => {});
      }
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [loadModules]);

  // WebSocket /ws en tiempo real para progreso de descargas y extracción (compatible StrictMode + deduplicado)
  useEffect(() => {
    let active = true;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws`);
    ws.onmessage = (ev) => {
      if (!active) return;
      try {
        const msg = JSON.parse(ev.data) as ModuleInstallProgressEvent | BatchInstallProgressEvent;
        if (msg.type === "module_install_progress" && msg.module_id) {
          const dedupeKey = `${msg.status}:${msg.progress}:${msg.message}`;
          if (progressDedupeRef.current[msg.module_id] === dedupeKey) {
            return;
          }
          progressDedupeRef.current[msg.module_id] = dedupeKey;
          setProgressByModule((prev) => ({ ...prev, [msg.module_id]: msg }));
          if (msg.status === "completed") {
            loadModules(false);
          }
        } else if (msg.type === "batch_install_progress") {
          setInstallingAll(Boolean(msg.running));
          setGlobalInstallStep(msg.step || "");
          setGlobalInstallProgress(msg.progress || 0);
          setBatchSuccessCount(msg.success_count || 0);
          setBatchErrorCount(msg.error_count || 0);
          setBatchTotalCount(msg.total_count || 0);
          if (!msg.running) {
            loadModules(false);
          }
        }
      } catch {
        // Ignorar payloads no JSON
      }
    };
    return () => {
      active = false;
      ws.onmessage = null;
      ws.close();
    };
  }, [loadModules]);

  // Polling auxiliar mientras una instalación masiva o individual está activa
  useEffect(() => {
    const hasActiveSingle = Object.values(progressByModule).some(
      (p) => p.status === "downloading" || p.status === "extracting",
    );
    if (!installingAll && !hasActiveSingle) {
      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
      return;
    }

    const timer = window.setInterval(async () => {
      try {
        const st = await api.getInstallStatus();
        if (st.modules) {
          setProgressByModule((prev) => ({ ...prev, ...st.modules }));
        }
        if (installingAll) {
          setGlobalInstallStep(st.step || "");
          setGlobalInstallProgress(st.progress || 0);
          setBatchSuccessCount(st.success_count || 0);
          setBatchErrorCount(st.error_count || 0);
          setBatchTotalCount(st.total_count || 0);
          if (!st.running) {
            setInstallingAll(false);
            loadModules(false);
          }
        }
      } catch {
        // Ignorar fallo puntual de polling
      }
    }, 800);
    pollTimerRef.current = timer;
    return () => window.clearInterval(timer);
  }, [installingAll, progressByModule, loadModules]);

  const showSaved = (label: string) => {
    setSavedBadge(label);
    setTimeout(() => setSavedBadge(""), 2500);
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdates(true);
    try {
      await loadModules(true);
      const sysUpd = await api.checkSystemUpdate(true);
      setSystemUpdate(sysUpd);
      showSaved("Versiones actualizadas");
    } catch (err) {
      setModulesError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingUpdates(false);
    }
  };

  const handleInstallModule = async (moduleId: string) => {
    setModulesError("");
    setProgressByModule((prev) => ({
      ...prev,
      [moduleId]: {
        type: "module_install_progress",
        module_id: moduleId,
        status: "downloading",
        progress: 2,
        downloaded_bytes: 0,
        total_bytes: 0,
        message: "Iniciando descarga...",
        timestamp_utc: new Date().toISOString(),
      },
    }));
    try {
      await api.installModule(moduleId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProgressByModule((prev) => ({
        ...prev,
        [moduleId]: {
          type: "module_install_progress",
          module_id: moduleId,
          status: "error",
          progress: 0,
          downloaded_bytes: 0,
          total_bytes: 0,
          message: msg,
          timestamp_utc: new Date().toISOString(),
        },
      }));
    }
  };

  const runBatchInstall = async (ids: string[]) => {
    if (ids.length === 0) return;
    setModulesError("");
    try {
      const res = await api.installModulesBatch(ids);
      if (res.status === "already_running") {
        showSaved("Instalación ya en curso");
        return;
      }
      setInstallingAll(true);
      setBatchTotalCount(res.total || ids.length);
      setBatchSuccessCount(0);
      setBatchErrorCount(0);
      setGlobalInstallStep(`Instalando 1/${res.total || ids.length}...`);
      setGlobalInstallProgress(4);
      setSelectedIds([]);
    } catch (err) {
      setModulesError(err instanceof Error ? err.message : String(err));
    }
  };

  const toggleSelected = (moduleId: string) => {
    setSelectedIds((prev) =>
      prev.includes(moduleId) ? prev.filter((id) => id !== moduleId) : [...prev, moduleId],
    );
  };

  const installedCount = modules.filter((m) => m.is_available).length;
  const filteredModules = modules.filter((m) => {
    const targets = m.supported_target_os || ["any"];
    if (toolFilter === "any") return targets.includes("any");
    return targets.includes(toolFilter);
  });
  const missingInstallableIds = modules
    .filter((m) => m.can_install && m.host_supported && !m.is_available)
    .map((m) => m.module_id);
  const filteredMissingIds = filteredModules
    .filter((m) => m.can_install && m.host_supported && !m.is_available)
    .map((m) => m.module_id);
  const outdatedInstallableIds = modules
    .filter((m) => m.can_install && m.host_supported && m.is_available && m.update_available)
    .map((m) => m.module_id);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-2">
        <div className="flex gap-1 text-xs">
          {[
            { id: "profile", label: "Perfil de Perito" },
            { id: "ai", label: "Motor de IA" },
            { id: "tools", label: `Módulos Forenses (${installedCount}/${modules.length})` },
            { id: "plugins", label: "Plugins" },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id as SettingsTab)}
              className={`px-3 py-1.5 rounded font-medium transition-colors ${
                tab === t.id ? "bg-[#F9FAFB] text-[#0B3DBA] border border-[#E5E7EB]" : "text-[#6B7280] hover:text-[#111827]"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        {savedBadge && (
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-600 border border-emerald-500/30 text-xs font-mono">
            <Check className="w-3.5 h-3.5" /> {savedBadge}
          </span>
        )}
      </div>

      {tab === "profile" && (
        <div className="bg-white border border-[#E5E7EB] rounded p-4 space-y-3 max-w-3xl">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#111827]">Perfil Global del Perito</h2>
            <button
              onClick={() => api.updateProfile(profile).then(() => showSaved("Guardado"))}
              className="px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white"
            >
              Guardar Perfil
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
            <input placeholder="Nombre completo" value={profile.full_name} onChange={(e) => setProfile({ ...profile, full_name: e.target.value })} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2" />
            <input placeholder="Nº Colegiado / TIP" value={profile.collegiate_number} onChange={(e) => setProfile({ ...profile, collegiate_number: e.target.value })} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2" />
            <input placeholder="Titulación" value={profile.qualification} onChange={(e) => setProfile({ ...profile, qualification: e.target.value })} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2" />
            <input placeholder="Empresa / Laboratorio" value={profile.company} onChange={(e) => setProfile({ ...profile, company: e.target.value })} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2" />
            <input placeholder="Ciudad" value={profile.city} onChange={(e) => setProfile({ ...profile, city: e.target.value })} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2" />
            <input placeholder="Correo electrónico" value={profile.email} onChange={(e) => setProfile({ ...profile, email: e.target.value })} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2" />
          </div>
          <div className="pt-3 border-t border-[#E5E7EB] space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#111827]">Autoridad de Sellado de Tiempo (TSA RFC 3161)</span>
              <button
                type="button"
                onClick={() => api.updateTsaSettings(tsaUrl).then(() => showSaved("URL TSA guardada"))}
                className="px-3 py-1 rounded bg-[#F9FAFB] border border-[#E5E7EB] hover:border-[#0B3DBA] text-xs font-semibold text-[#0B3DBA]"
              >
                Guardar TSA
              </button>
            </div>
            <input
              placeholder="https://freetsa.org/tsr"
              value={tsaUrl}
              onChange={(e) => setTsaUrl(e.target.value)}
              className="w-full bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 text-xs font-mono"
            />
            <p className="text-[11px] text-[#6B7280]">
              Configurable para usar TSAs cualificadas (FNMT, DigiCert, corporativa o https://freetsa.org/tsr). Nunca se contacta automáticamente.
            </p>
          </div>
        </div>
      )}

      {tab === "ai" && (
        <div className="bg-white border border-[#E5E7EB] rounded p-4 space-y-4 max-w-3xl">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#111827]">
              <Cpu className="w-4 h-4 text-[#0B3DBA]" /> Motor IA para Redacción Pericial
            </div>
            <div className="flex flex-wrap gap-2 text-xs">
              {aiBackend === "ollama" && (
                <button
                  type="button"
                  onClick={async () => {
                    const r = await api.getOllamaModels(ollamaUrl);
                    setOllamaModels(r.models);
                    setStatusMsg(r.ok ? `Ollama: ${r.models.length} modelos detectados.` : `Ollama no accesible: ${r.error}`);
                  }}
                  className="px-3 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] hover:border-zinc-600 text-[#111827]"
                >
                  Refrescar modelos
                </button>
              )}
              <button
                type="button"
                disabled={testingAi}
                onClick={async () => {
                  setTestingAi(true);
                  setTestResult(null);
                  try {
                    const res = await api.testAiConnection({
                      ai_provider: aiBackend,
                      ai_model: aiModel,
                      ai_base_url: ollamaUrl,
                      ai_api_key: aiApiKey,
                    });
                    if (res.ok) {
                      setTestResult({ ok: true, text: `Conexión OK (${res.provider} / ${res.model}) — ${res.latency_ms} ms` });
                    } else {
                      setTestResult({ ok: false, text: res.error || "Fallo de conexión con el proveedor IA." });
                    }
                  } catch (e) {
                    setTestResult({ ok: false, text: String(e) });
                  } finally {
                    setTestingAi(false);
                  }
                }}
                className="px-3 py-1.5 rounded bg-emerald-50 border border-emerald-300 hover:bg-emerald-100 text-emerald-800 font-medium disabled:opacity-50"
              >
                {testingAi ? "Probando..." : "Probar Conexión IA"}
              </button>
              <button
                type="button"
                onClick={() =>
                  api.updateAiSettings({
                    ai_provider: aiBackend,
                    ai_model: aiModel,
                    ai_api_key: aiApiKey,
                    ai_base_url: ollamaUrl,
                    mode: aiBackend,
                    model_name: aiModel,
                    ollama_url: ollamaUrl,
                    gguf_path: ggufPath,
                  }).then((saved) => {
                    setAiApiKey(saved.ai_api_key || "");
                    setHasApiKey(Boolean(saved.has_api_key));
                    showSaved("Guardado");
                  })
                }
                className="px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold"
              >
                Guardar Configuración IA
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <select
              value={aiBackend === "none" ? "deterministic" : aiBackend}
              onChange={(e) => {
                const v = e.target.value;
                setAiBackend(v);
                setTestResult(null);
                if (v === "ollama") {
                  setOllamaUrl("http://127.0.0.1:11434");
                } else if (v === "gemini") {
                  setOllamaUrl("https://generativelanguage.googleapis.com/v1beta/openai");
                  if (!aiModel || aiModel.includes(":")) setAiModel("gemini-2.5-flash");
                } else if (v === "openai_compatible") {
                  setOllamaUrl("https://api.openai.com/v1");
                  if (!aiModel || aiModel.includes(":")) setAiModel("gpt-4o-mini");
                }
              }}
              className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2"
            >
              <option value="ollama">Ollama (100% Local / Offline)</option>
              <option value="gemini">Google Gemini API (Rápido / Nube)</option>
              <option value="openai_compatible">API Compatible OpenAI (OpenAI / Groq / OpenRouter)</option>
              <option value="deterministic">Sin IA (Modo Determinista)</option>
            </select>

            {aiBackend !== "none" && aiBackend !== "deterministic" && (
              aiBackend === "ollama" && ollamaModels.length > 0 ? (
                <select value={aiModel} onChange={(e) => setAiModel(e.target.value)} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 font-mono">
                  {ollamaModels.map((m) => <option key={m.name} value={m.name}>{m.name} ({m.size_gb} GB)</option>)}
                </select>
              ) : (
                <input
                  value={aiModel}
                  onChange={(e) => setAiModel(e.target.value)}
                  placeholder={aiBackend === "gemini" ? "Modelo (ej. gemini-2.5-flash)" : "Modelo (ej. gpt-4o-mini / llama-3.3-70b-versatile)"}
                  className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 font-mono"
                />
              )
            )}

            {aiBackend !== "none" && aiBackend !== "deterministic" && (
              <input
                value={ollamaUrl}
                onChange={(e) => setOllamaUrl(e.target.value)}
                placeholder="Base URL (ej. https://api.openai.com/v1)"
                className="bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 font-mono"
              />
            )}

            {(aiBackend === "openai_compatible" || aiBackend === "gemini") && (
              <div className="relative flex items-center">
                <input
                  type={showApiKey ? "text" : "password"}
                  value={aiApiKey}
                  onChange={(e) => setAiApiKey(e.target.value)}
                  placeholder={hasApiKey ? "Clave API guardada (dejar igual para conservar)" : "API Key"}
                  className="w-full bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-2 pr-9 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowApiKey((v) => !v)}
                  className="absolute right-2.5 text-[#6B7280] hover:text-[#111827]"
                  title={showApiKey ? "Ocultar" : "Mostrar"}
                >
                  {showApiKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            )}
          </div>

          {aiBackend === "openai_compatible" && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-[#6B7280]">Presets URL:</span>
              {[
                { label: "OpenAI", url: "https://api.openai.com/v1", mod: "gpt-4o-mini" },
                { label: "Groq", url: "https://api.groq.com/openai/v1", mod: "llama-3.3-70b-versatile" },
                { label: "OpenRouter", url: "https://openrouter.ai/api/v1", mod: "openai/gpt-4o-mini" },
              ].map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => { setOllamaUrl(p.url); setAiModel(p.mod); }}
                  className="px-2 py-0.5 rounded bg-[#F3F4F6] hover:bg-[#E5E7EB] text-[#111827]"
                >
                  {p.label}
                </button>
              ))}
            </div>
          )}

          {(aiBackend === "gemini" || aiBackend === "openai_compatible") && (
            <div className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded p-2.5">
              Modo Nube: solo se envían resúmenes estadísticos saneados, nunca imágenes ni archivos originales. Para casos con secreto de sumario, utiliza Ollama local.
            </div>
          )}

          {(aiBackend === "none" || aiBackend === "deterministic") && (
            <div className="text-xs text-[#4B5563] bg-[#F9FAFB] border border-[#E5E7EB] rounded p-2.5">
              Modo determinista activo: los informes y PDFs se generarán al instante a partir de los datos reales y gráficos matplotlib sin usar ningún LLM.
            </div>
          )}

          {testResult && (
            <div className={`text-xs font-mono rounded p-2.5 border ${testResult.ok ? "bg-emerald-50 text-emerald-800 border-emerald-200" : "bg-rose-50 text-rose-800 border-rose-200"}`}>
              {testResult.text}
            </div>
          )}
          {statusMsg && <div className="text-xs font-mono text-[#0B3DBA]">{statusMsg}</div>}
        </div>
      )}

      {tab === "tools" && (
        <div className="space-y-3">
          {systemUpdate?.update_available && (
            <div className="flex flex-wrap items-center justify-between gap-2 bg-amber-50 border border-amber-200 rounded px-3 py-2 text-xs text-amber-900">
              <div className="flex items-center gap-2">
                <ArrowUpCircle className="w-4 h-4 text-amber-600 shrink-0" />
                <span>
                  Nueva versión disponible de <strong>PRAETOR DFIR</strong>:{" "}
                  <span className="font-mono font-semibold">
                    v{systemUpdate.current_version} → v{systemUpdate.latest_version}
                  </span>
                </span>
              </div>
              {systemUpdate.release_url && (
                <a
                  href={systemUpdate.release_url}
                  target="_blank"
                  rel="noreferrer"
                  className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-700 text-white font-semibold"
                >
                  Ver Release
                </a>
              )}
            </div>
          )}

          {installingAll && (
            <div className="sticky top-0 z-10 bg-[#EFF6FF] border border-blue-300 rounded p-3 space-y-1.5 text-xs shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-2 font-medium text-[#0B3DBA]">
                <span>{globalInstallStep || "Procesando cola de módulos..."}</span>
                <div className="flex items-center gap-3 font-mono text-[11px]">
                  {batchTotalCount > 0 && (
                    <>
                      <span className="text-emerald-700">Éxitos: {batchSuccessCount}</span>
                      {batchErrorCount > 0 && <span className="text-rose-600">Errores: {batchErrorCount}</span>}
                    </>
                  )}
                  <span>{globalInstallProgress}%</span>
                </div>
              </div>
              <div className="w-full h-2 bg-blue-100 rounded overflow-hidden">
                <div
                  className="h-full bg-[#0B3DBA] transition-all duration-300"
                  style={{ width: `${Math.max(4, globalInstallProgress)}%` }}
                />
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => runBatchInstall(selectedIds.length > 0 ? selectedIds : missingInstallableIds)}
                disabled={installingAll || busy || (selectedIds.length === 0 && missingInstallableIds.length === 0)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                {selectedIds.length > 0
                  ? `Instalar seleccionados (${selectedIds.length})`
                  : `Instalar pendientes (${missingInstallableIds.length})`}
              </button>

              {outdatedInstallableIds.length > 0 && (
                <button
                  type="button"
                  onClick={() => runBatchInstall(outdatedInstallableIds)}
                  disabled={installingAll || busy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-700 text-white font-semibold disabled:opacity-50"
                >
                  <ArrowUpCircle className="w-3.5 h-3.5" />
                  Actualizar disponibles ({outdatedInstallableIds.length})
                </button>
              )}

              <button
                type="button"
                onClick={handleCheckUpdates}
                disabled={checkingUpdates || busy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-white border border-[#E5E7EB] hover:border-[#0B3DBA] text-[#111827] font-medium disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-[#0B3DBA] ${checkingUpdates ? "animate-spin" : ""}`} />
                Buscar actualizaciones
                {updatesCount > 0 && (
                  <span className="ml-0.5 px-1.5 py-0.2 rounded-full bg-amber-500 text-white text-[10px] font-mono">
                    {updatesCount}
                  </span>
                )}
              </button>

              <button
                type="button"
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.scanTools();
                    await loadModules(false);
                    showSaved("Autodetección completada");
                  } finally {
                    setBusy(false);
                  }
                }}
                disabled={busy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] hover:border-zinc-400 text-[#111827] disabled:opacity-50"
              >
                <FolderSearch className="w-3.5 h-3.5 text-[#0B3DBA]" /> Autodetectar Locales
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setSelectedIds(Array.from(new Set([...selectedIds, ...filteredMissingIds])))}
                disabled={filteredMissingIds.length === 0}
                className="px-2.5 py-1.5 rounded bg-white border border-[#E5E7EB] hover:border-[#0B3DBA] text-[#111827] disabled:opacity-40"
              >
                Seleccionar no instalados ({filteredMissingIds.length})
              </button>
              {selectedIds.length > 0 && (
                <button
                  type="button"
                  onClick={() => setSelectedIds([])}
                  className="px-2.5 py-1.5 rounded bg-white border border-[#E5E7EB] hover:border-rose-400 text-rose-600"
                >
                  Limpiar selección ({selectedIds.length})
                </button>
              )}
              <button
                type="button"
                onClick={() => setShowTokenConfig((v) => !v)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] text-[#4B5563] hover:text-[#111827]"
                title="Configurar GITHUB_TOKEN opcional para evitar límites de tasa de GitHub"
              >
                <KeyRound className="w-3.5 h-3.5 text-[#0B3DBA]" />
                {hasGithubToken ? "GITHUB_TOKEN activo" : "GITHUB_TOKEN"}
              </button>
            </div>
          </div>

          {showTokenConfig && (
            <div className="bg-white border border-[#E5E7EB] rounded p-3 flex flex-wrap items-center gap-2 text-xs">
              <span className="text-[#4B5563] font-medium">GITHUB_TOKEN (opcional):</span>
              <div className="relative flex-1 min-w-[240px] flex items-center">
                <input
                  type={showGithubToken ? "text" : "password"}
                  value={githubToken}
                  onChange={(e) => setGithubToken(e.target.value)}
                  placeholder="ghp_... (aumenta el límite de consultas a GitHub API)"
                  className="w-full bg-[#F9FAFB] border border-[#E5E7EB] rounded px-3 py-1.5 pr-8 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowGithubToken((v) => !v)}
                  className="absolute right-2 text-[#6B7280] hover:text-[#111827]"
                >
                  {showGithubToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
              <button
                type="button"
                onClick={async () => {
                  const res = await api.updateGithubSettings(githubToken);
                  setGithubToken(res.github_token || "");
                  setHasGithubToken(Boolean(res.has_token));
                  showSaved("Token guardado");
                }}
                className="px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold"
              >
                Guardar
              </button>
            </div>
          )}

          {installingAll && (
            <div className="bg-[#EFF6FF] border border-blue-200 rounded p-3 space-y-1.5 text-xs">
              <div className="flex items-center justify-between font-medium text-[#0B3DBA]">
                <span>{globalInstallStep || "Procesando cola de módulos..."}</span>
                <span className="font-mono">{globalInstallProgress}%</span>
              </div>
              <div className="w-full h-1.5 bg-blue-100 rounded overflow-hidden">
                <div
                  className="h-full bg-[#0B3DBA] transition-all duration-300"
                  style={{ width: `${Math.max(4, globalInstallProgress)}%` }}
                />
              </div>
            </div>
          )}

          <div className="flex gap-1.5 text-xs">
            {([
              { id: "windows", label: "Windows" },
              { id: "linux", label: "Linux / Ubuntu" },
              { id: "macos", label: "macOS" },
              { id: "any", label: "Universales" },
            ] as const).map((f) => (
              <button
                key={f.id}
                onClick={() => setToolFilter(f.id)}
                className={`px-3 py-1 rounded font-medium border ${
                  toolFilter === f.id
                    ? "bg-[#EFF6FF] text-[#0B3DBA] border-[#0B3DBA]"
                    : "bg-white text-[#4B5563] border-[#E5E7EB]"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          {modulesLoading && modules.length === 0 ? (
            <div className="bg-white border border-[#E5E7EB] rounded p-6 text-center text-xs text-[#6B7280] flex items-center justify-center gap-2">
              <RefreshCw className="w-4 h-4 animate-spin text-[#0B3DBA]" />
              Consultando estado y versiones de módulos forenses...
            </div>
          ) : modulesError ? (
            <div className="bg-rose-50 border border-rose-200 rounded p-4 text-xs text-rose-800 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Error cargando módulos: {modulesError}</span>
              </div>
              <button
                onClick={() => loadModules(false)}
                className="px-3 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white font-semibold shrink-0"
              >
                Reintentar
              </button>
            </div>
          ) : filteredModules.length === 0 ? (
            <div className="bg-white border border-[#E5E7EB] rounded p-6 text-center text-xs text-[#6B7280]">
              No hay módulos registrados para el filtro seleccionado.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {filteredModules.map((m) => {
                const prog = progressByModule[m.module_id];
                const isWorking = prog && (prog.status === "downloading" || prog.status === "extracting");
                const isError = prog?.status === "error";
                const rawInst = m.installed_version || "";
                const rawLat = m.latest_version || "";
                const stripMeta = (v: string) => v.split("+")[0].trim();
                const instShort = m.installed_version_short || stripMeta(rawInst);
                const latShort = m.latest_version_short || stripMeta(rawLat);
                const instVer = instShort ? (instShort.startsWith("v") ? instShort : `v${instShort}`) : "";
                const latVer = latShort ? (latShort.startsWith("v") ? latShort : `v${latShort}`) : "";
                const instFull = rawInst ? (rawInst.startsWith("v") ? rawInst : `v${rawInst}`) : "";
                const latFull = rawLat ? (rawLat.startsWith("v") ? rawLat : `v${rawLat}`) : "";

                let badgeEl: React.ReactNode;
                if (!m.is_available) {
                  badgeEl = (
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-rose-500/15 text-rose-600 border border-rose-500/20">
                      NO INSTALADO
                    </span>
                  );
                } else if (m.update_available && instVer && latVer) {
                  badgeEl = (
                    <span
                      title={`${instFull} → ${latFull}`}
                      className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/15 text-amber-700 border border-amber-500/30"
                    >
                      ACTUALIZACIÓN · {instVer} → {latVer}
                    </span>
                  );
                } else {
                  badgeEl = (
                    <span
                      title={instFull || undefined}
                      className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/15 text-emerald-700 border border-emerald-500/25"
                    >
                      {instVer ? `INSTALADO · ${instVer}` : "INSTALADO"}
                    </span>
                  );
                }

                const isSelected = selectedIds.includes(m.module_id);
                const selectable = m.can_install && m.host_supported;

                return (
                  <div
                    key={m.module_id}
                    className={`bg-white border rounded p-3 flex flex-col justify-between gap-2 text-xs transition-colors ${
                      isSelected ? "border-[#0B3DBA] ring-1 ring-[#0B3DBA]/30 bg-[#EFF6FF]/30" : "border-[#E5E7EB]"
                    }`}
                  >
                    <div className="space-y-1">
                      <div className="flex items-start justify-between gap-2">
                        <label className="flex items-start gap-2 cursor-pointer min-w-0">
                          {selectable && (
                            <input
                              type="checkbox"
                              checked={isSelected}
                              onChange={() => toggleSelected(m.module_id)}
                              className="mt-0.5 rounded border-[#D1D5DB] text-[#0B3DBA] focus:ring-[#0B3DBA]"
                            />
                          )}
                          <span className="font-semibold text-[#111827] leading-tight">{m.name}</span>
                        </label>
                        <span className="shrink-0">{badgeEl}</span>
                      </div>
                      <div className="text-[11px] text-[#6B7280] font-mono truncate">
                        {m.resolved_path || m.executable_name}
                      </div>
                      {m.github_repo && (
                        <div className="text-[10px] text-[#9CA3AF] font-mono truncate">
                          {m.github_repo}{latVer ? ` · última ${latVer}` : ""}
                        </div>
                      )}
                    </div>

                    {isWorking && prog && (
                      <div className="space-y-1 pt-1">
                        <div className="flex items-center justify-between text-[10px] font-mono text-[#0B3DBA]">
                          <span className="truncate">{prog.message}</span>
                          <span>{prog.progress}%</span>
                        </div>
                        <div className="w-full h-1.5 bg-[#EFF6FF] rounded overflow-hidden">
                          <div
                            className="h-full bg-[#0B3DBA] transition-all duration-200"
                            style={{ width: `${Math.max(5, prog.progress)}%` }}
                          />
                        </div>
                      </div>
                    )}

                    {isError && prog && (
                      <div className="text-[10px] text-rose-600 bg-rose-50 border border-rose-200 rounded px-2 py-1">
                        {prog.message}
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-2 pt-1 border-t border-[#F3F4F6]">
                      <span className="text-[10px] uppercase font-mono text-[#6B7280]">{m.category}</span>
                      {m.install_method === "builtin" ? (
                        <span className="text-[11px] font-medium text-emerald-700">Integrado</span>
                      ) : !m.can_install ? (
                        <span className="text-[11px] text-[#6B7280]">Detección local</span>
                      ) : !m.is_available ? (
                        <button
                          type="button"
                          disabled={Boolean(isWorking)}
                          onClick={() => handleInstallModule(m.module_id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold disabled:opacity-50"
                        >
                          <Download className="w-3 h-3" /> {isWorking ? "Instalando..." : "Instalar"}
                        </button>
                      ) : m.update_available ? (
                        <button
                          type="button"
                          disabled={Boolean(isWorking)}
                          onClick={() => handleInstallModule(m.module_id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-700 text-white font-semibold disabled:opacity-50"
                        >
                          <ArrowUpCircle className="w-3 h-3" /> {isWorking ? "Actualizando..." : "Actualizar"}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={Boolean(isWorking)}
                          onClick={() => handleInstallModule(m.module_id)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#F9FAFB] hover:bg-[#F3F4F6] border border-[#E5E7EB] text-[#4B5563] text-[11px] disabled:opacity-50"
                        >
                          <RotateCw className="w-3 h-3" /> {isWorking ? "Reinstalando..." : "Reinstalar"}
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === "plugins" && (
        <div className="bg-white border border-[#E5E7EB] rounded p-4 space-y-3 max-w-3xl">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[#111827]">Plugins Personalizados (plugins/custom/)</h2>
              <p className="text-xs text-[#6B7280]">Añade conectores YAML o importa archivos de la comunidad.</p>
            </div>
            <button onClick={() => setShowModal(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-xs font-semibold text-white">
              <Plus className="w-3.5 h-3.5" /> + Añadir Nuevo Plugin
            </button>
          </div>
          <div className="pt-2 border-t border-[#E5E7EB] flex items-center justify-between text-xs">
            <span className="text-[#6B7280]">Entorno de pruebas: cargar escenario de demostración (CASO-2026-114).</span>
            <button onClick={() => api.loadDemoCase().then(() => showSaved("Caso Demo cargado"))} className="px-3 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-white">
              Cargar Caso Demo
            </button>
          </div>
        </div>
      )}

      {showModal && <AddPluginModal onClose={() => setShowModal(false)} onCreated={() => loadModules(false)} />}
    </div>
  );
};
