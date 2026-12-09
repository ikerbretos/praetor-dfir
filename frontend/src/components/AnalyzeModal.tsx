import React, { useEffect, useState } from "react";
import { Play, Terminal, X } from "lucide-react";
import { api, CaseItem, EvidenceItem } from "../api/client";

const MODULE_GROUPS = [
  {
    title: "1. Dispositivos USB y Almacenamiento",
    modules: [
      { id: "recmd", label: "RECmd (Registro USBSTOR / MountPoints2)" },
      { id: "lecmd", label: "LECmd (Accesos directos .lnk)" },
      { id: "sbecmd", label: "SBECmd (Shellbags)" },
    ],
  },
  {
    title: "2. Archivos Eliminados y Sistema de Archivos",
    modules: [
      { id: "tsk_evidence", label: "Explorador Directo (.E01 / .dd / TSK)" },
      { id: "mftecmd", label: "MFTECmd ($MFT / $UsnJrnl)" },
      { id: "rbcmd", label: "RBCmd (Papelera $I/$R)" },
      { id: "photorec", label: "PhotoRec (Carving borrados)" },
    ],
  },
  {
    title: "3. Navegadores e Historial Web",
    modules: [
      { id: "hindsight", label: "Hindsight (Chrome / Edge / Brave)" },
      { id: "firefox_native", label: "Firefox Parser (places.sqlite)" },
    ],
  },
  {
    title: "4. Ejecución de Programas",
    modules: [
      { id: "pecmd", label: "PECmd (Prefetch)" },
      { id: "amcacheparser", label: "AmcacheParser" },
      { id: "appcompatcache", label: "AppCompatCacheParser (ShimCache)" },
      { id: "jlecmd", label: "JLECmd (Jump Lists)" },
    ],
  },
  {
    title: "5. Logs de Eventos y Amenazas (Sigma / YARA)",
    modules: [
      { id: "evtxecmd", label: "EvtxECmd (.evtx)" },
      { id: "hayabusa", label: "Hayabusa (Reglas Sigma)" },
      { id: "chainsaw", label: "Chainsaw (Sigma Hunt)" },
      { id: "yara", label: "YARA Scanner" },
    ],
  },
  {
    title: "6. Metadatos, Correo y Documentos",
    modules: [
      { id: "exiftool", label: "ExifTool (Office / PDF / Imágenes)" },
      { id: "email_parser", label: "Análisis de Correo (.pst / .ost / .msg / .eml / .mbox)" },
    ],
  },
  {
    title: "7. Artefactos Linux / Ubuntu",
    modules: [
      { id: "linux_artifacts", label: "Artefactos Nativos Linux (auth.log, syslog, .bash_history, .trashinfo, cron, systemd)" },
      { id: "dissect_runner", label: "Dissect (Fox-IT, análisis integral Linux / Windows)" },
    ],
  },
  {
    title: "8. Memoria RAM y Super Timeline (Universales)",
    modules: [
      { id: "volatility3", label: "Volatility 3 (Memoria RAM Windows / Linux)" },
      { id: "plaso", label: "Plaso (Super Timeline log2timeline)" },
      { id: "bulk_extractor", label: "Bulk Extractor (Emails, URLs, IPs)" },
    ],
  },
  {
    title: "9. Artefactos macOS",
    modules: [
      { id: "mac_apt", label: "mac_apt (Suite Integral macOS)" },
    ],
  },
];

const PRESETS: { label: string; ids: string[] }[] = [
  { label: "Solo Dispositivos USB", ids: ["recmd", "lecmd", "sbecmd"] },
  { label: "Archivos Eliminados + Navegadores", ids: ["tsk_evidence", "mftecmd", "rbcmd", "hindsight", "firefox_native"] },
  { label: "Ejecución y Persistencia", ids: ["pecmd", "amcacheparser", "appcompatcache", "jlecmd"] },
  {
    label: "Triage Linux / Ubuntu",
    ids: ["tsk_evidence", "linux_artifacts", "dissect_runner", "firefox_native", "hindsight", "exiftool", "yara"],
  },
  {
    label: "Triage macOS",
    ids: ["tsk_evidence", "mac_apt", "firefox_native", "hindsight", "email_parser", "exiftool", "yara"],
  },
  { label: "Triage Completo", ids: MODULE_GROUPS.flatMap((g) => g.modules.map((m) => m.id)) },
];

interface AnalyzeModalProps {
  activeCase: CaseItem;
  evidence: EvidenceItem;
  onClose: () => void;
}

export const AnalyzeModal: React.FC<AnalyzeModalProps> = ({ activeCase, evidence, onClose }) => {
  const [selected, setSelected] = useState<string[]>(["tsk_evidence", "recmd", "lecmd", "sbecmd"]);
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);

  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/cases/${activeCase.case_id}`);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "module_started") {
          setLogs((p) => [...p, `[INICIO] Ejecutando ${msg.module_id}...`]);
        } else if (msg.type === "module_finished") {
          const r = msg.result;
          if (r.skipped) {
            setLogs((p) => [...p, `[OMITIDO] ${r.module_id}: ${r.skip_reason || "No aplica al SO"}`]);
          } else if (r.success) {
            setLogs((p) => [...p, `[OK] ${r.module_id}: ${r.records_ingested} artefactos ingeridos.`]);
          } else {
            setLogs((p) => [...p, `[AVISO] ${r.module_id}: ${r.error_message}`]);
          }
        } else if (msg.type === "task_completed") {
          setLogs((p) => [...p, `[FIN] Análisis completado. Alertas generadas: ${msg.alerts_generated}.`]);
          setRunning(false);
        }
      } catch {
        setLogs((p) => [...p, ev.data]);
      }
    };
    return () => ws.close();
  }, [activeCase.case_id]);

  const toggle = (id: string) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleRun = async () => {
    if (selected.length === 0) return;
    setRunning(true);
    await api.runModules(activeCase.case_id, {
      evidence_id: evidence.evidence_id,
      evidence_path: evidence.source_path,
      selected_modules: selected,
      actor: activeCase.examiner,
    });
    onClose();
  };

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-white border border-[#E5E7EB] rounded-lg w-full max-w-3xl max-h-[90vh] flex flex-col overflow-hidden">
        <div className="px-4 py-3 border-b border-[#E5E7EB] flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-[#111827]">Configurar y Analizar Evidencia</h3>
            <p className="text-[11px] font-mono text-[#0B3DBA]">{evidence.name} ({evidence.source_path})</p>
          </div>
          <button onClick={onClose} className="text-[#6B7280] hover:text-white"><X className="w-4 h-4" /></button>
        </div>

        <div className="p-4 overflow-y-auto space-y-4 flex-1">
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => setSelected(p.ids)}
                className="px-2.5 py-1 rounded bg-[#F9FAFB] border border-[#E5E7EB] hover:border-amber-500/60 text-[11px] text-[#111827] font-medium"
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {MODULE_GROUPS.map((g) => (
              <div key={g.title} className="bg-[#F9FAFB] border border-[#E5E7EB] rounded p-3 space-y-1.5">
                <div className="text-xs font-semibold text-[#0B3DBA]">{g.title}</div>
                {g.modules.map((m) => (
                  <label key={m.id} className="flex items-center gap-2 text-xs text-[#4B5563] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={selected.includes(m.id)}
                      onChange={() => toggle(m.id)}
                      className="accent-amber-500"
                    />
                    <span>{m.label}</span>
                  </label>
                ))}
              </div>
            ))}
          </div>

          {logs.length > 0 && (
            <div className="bg-[#F9FAFB] border border-[#E5E7EB] rounded p-3">
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-[#0B3DBA] mb-1">
                <Terminal className="w-3.5 h-3.5" /> Progreso en Tiempo Real
              </div>
              <div className="max-h-32 overflow-y-auto font-mono text-[11px] space-y-0.5 text-[#4B5563]">
                {logs.map((l, i) => <div key={i}>{l}</div>)}
              </div>
            </div>
          )}
        </div>

        <div className="px-4 py-3 border-t border-[#E5E7EB] flex items-center justify-between">
          <span className="text-xs font-mono text-[#6B7280]">{selected.length} módulos seleccionados</span>
          <button
            onClick={handleRun}
            disabled={running || selected.length === 0}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] disabled:opacity-40 text-xs font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> {running ? "Analizando..." : "Iniciar Análisis Selectivo"}
          </button>
        </div>
      </div>
    </div>
  );
};
