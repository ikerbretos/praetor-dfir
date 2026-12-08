import React, { useEffect, useState } from "react";
import { Check, Cpu, Download, ExternalLink, Eye, EyeOff, FolderSearch, Plus, Sparkles } from "lucide-react";
import { api, ExaminerProfile, PluginStatus } from "../api/client";
import { AddPluginModal } from "../components/AddPluginModal";

type SettingsTab = "profile" | "ai" | "tools" | "plugins";

export const SettingsView: React.FC = () => {
  const [tab, setTab] = useState<SettingsTab>("ai");
  const [modules, setModules] = useState<PluginStatus[]>([]);
  const [toolFilter, setToolFilter] = useState<"windows" | "linux" | "macos" | "any">("windows");
  const [toolsMeta, setToolsMeta] = useState<Record<string, { supported_target_os: string[]; install_hint: string }>>({});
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

  const loadModules = async () => {
    setModules(await api.listModules());
    api.getToolsStatus().then((r) => {
      const m: Record<string, { supported_target_os: string[]; install_hint: string }> = {};
      r.tools.forEach((t) => { m[t.module_id] = { supported_target_os: t.supported_target_os, install_hint: t.install_hint }; });
      setToolsMeta(m);
    }).catch(() => {});
  };

  useEffect(() => {
    loadModules();
    api.getProfile().then(setProfile).catch(() => {});
    api.getAiSettings().then((cfg) => {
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
          if (r.ok) {
            setOllamaModels(r.models);
            if (!mod && r.models.length > 0) setAiModel(r.models[0].name);
          }
        }).catch(() => {});
      }
    }).catch(() => {});
  }, []);

  const showSaved = (label: string) => {
    setSavedBadge(label);
    setTimeout(() => setSavedBadge(""), 2500);
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-2">
        <div className="flex gap-1 text-xs">
          {[
            { id: "profile", label: "Perfil de Perito" },
            { id: "ai", label: "Motor de IA" },
            { id: "tools", label: `Herramientas Forenses (${modules.filter((m) => m.is_available).length}/${modules.length})` },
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
          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-xs font-mono">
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
          <div className="flex flex-wrap gap-2 text-xs">
            <button
              onClick={async () => { setBusy(true); await api.autoInstallTools(); setBusy(false); loadModules(); }}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold"
            >
              <Sparkles className="w-3.5 h-3.5" /> Instalar Suite Forense (1 Clic)
            </button>
            <button
              onClick={async () => { setBusy(true); await api.scanTools(); setBusy(false); loadModules(); }}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#F9FAFB] border border-[#E5E7EB] text-[#111827]"
            >
              <FolderSearch className="w-3.5 h-3.5 text-[#0B3DBA]" /> Autodetectar Locales
            </button>
          </div>

          <div className="flex gap-1.5 text-xs">
            {([
              { id: "windows", label: "Windows" },
              { id: "linux", label: "Linux / Ubuntu" },
              { id: "macos", label: "macOS" },
              { id: "any", label: "Universales" },
            ] as const).map((f) => (
              <button key={f.id} onClick={() => setToolFilter(f.id)} className={`px-3 py-1 rounded font-medium border ${toolFilter === f.id ? "bg-[#EFF6FF] text-[#0B3DBA] border-[#0B3DBA]" : "bg-white text-[#4B5563] border-[#E5E7EB]"}`}>{f.label}</button>
            ))}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {modules.filter((m) => {
              const targets = toolsMeta[m.module_id]?.supported_target_os || ["any"];
              if (toolFilter === "any") return targets.includes("any");
              return targets.includes(toolFilter);
            }).map((m) => (
              <div key={m.module_id} className="bg-white border border-[#E5E7EB] rounded p-3 flex flex-col justify-between gap-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#111827] truncate">{m.name}</span>
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${m.is_available ? "bg-emerald-500/15 text-emerald-400" : "bg-rose-500/15 text-rose-400"}`}>
                    {m.is_available ? "ACTIVO" : "NO DETECTADO"}
                  </span>
                </div>
                <div className="text-[11px] text-[#6B7280] truncate">{m.version || m.executable_name}</div>
                {m.download_url && (
                  <a href={m.download_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[11px] text-[#0B3DBA] hover:underline">
                    <Download className="w-3 h-3" /> Descargar oficial <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
            ))}
          </div>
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
            <button onClick={() => api.loadDemoCase().then(() => showSaved("Caso Demo cargado"))} className="px-3 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-[#4B5563]">
              Cargar Caso Demo
            </button>
          </div>
        </div>
      )}

      {showModal && <AddPluginModal onClose={() => setShowModal(false)} onCreated={loadModules} />}
    </div>
  );
};


