import React, { useState } from "react";
import { Plus, Upload, X } from "lucide-react";
import { api } from "../api/client";

interface AddPluginModalProps {
  onClose: () => void;
  onCreated: () => void;
}

export const AddPluginModal: React.FC<AddPluginModalProps> = ({ onClose, onCreated }) => {
  const [tab, setTab] = useState<"quick" | "import">("quick");
  const [form, setForm] = useState({
    module_id: "",
    name: "",
    category: "custom",
    executable_name: "",
    command_args: "-f {input} -o {output}",
    output_format: "csv",
    col_ts: "Timestamp",
    col_path: "Path",
    col_name: "Name",
    col_summary: "Summary",
  });
  const [msg, setMsg] = useState("");

  const handleQuickCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const mid = form.module_id || form.name.toLowerCase().replace(/[^a-z0-9]+/g, "_");
    const yamlContent = [
      `module_id: ${mid}`,
      `name: ${form.name}`,
      `category: ${form.category}`,
      `executable_name: ${form.executable_name}`,
      `command_args: [${form.command_args.split(" ").map((a) => `"${a}"`).join(", ")}]`,
      `output_format: ${form.output_format}`,
      `output_glob: "*.${form.output_format}"`,
      `artifact_type: custom_${mid}`,
      `mapping:`,
      `  timestamp_utc: ${form.col_ts}`,
      `  path: ${form.col_path}`,
      `  name: ${form.col_name}`,
      `  summary: ${form.col_summary}`,
    ].join("\n");

    await api.uploadCustomYaml(`${mid}.yaml`, yamlContent);
    onCreated();
    onClose();
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const res = await api.uploadCustomYaml(file.name, text);
    setMsg(`Plugin '${res.module_id}' activado.`);
    onCreated();
    setTimeout(onClose, 800);
  };

  return (
    <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-white border border-[#E5E7EB] rounded-xl w-full max-w-lg shadow-2xl overflow-hidden">
        <div className="p-4 border-b border-[#E5E7EB] flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#0B3DBA] flex items-center gap-2">
            <Plus className="w-4 h-4" /> Añadir Nuevo Plugin Forense
          </h3>
          <button onClick={onClose} className="text-[#6B7280] hover:text-white"><X className="w-4 h-4" /></button>
        </div>

        <div className="flex border-b border-[#E5E7EB] text-xs">
          <button
            onClick={() => setTab("quick")}
            className={`flex-1 py-2.5 font-semibold ${tab === "quick" ? "text-[#0B3DBA] border-b-2 border-cyan-400 bg-cyan-500/5" : "text-[#6B7280]"}`}
          >
            Crear Conector Rápido
          </button>
          <button
            onClick={() => setTab("import")}
            className={`flex-1 py-2.5 font-semibold ${tab === "import" ? "text-[#0B3DBA] border-b-2 border-amber-400 bg-amber-500/5" : "text-[#6B7280]"}`}
          >
            Importar Plugin (.yaml)
          </button>
        </div>

        {tab === "quick" ? (
          <form onSubmit={handleQuickCreate} className="p-4 space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <input required placeholder="Nombre herramienta" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="bg-white border border-[#E5E7EB] rounded px-3 py-1.5" />
              <input required placeholder="Ejecutable (.exe / cli)" value={form.executable_name} onChange={(e) => setForm({ ...form, executable_name: e.target.value })} className="bg-white border border-[#E5E7EB] rounded px-3 py-1.5 font-mono" />
            </div>
            <input placeholder="Argumentos CLI ({input}, {output})" value={form.command_args} onChange={(e) => setForm({ ...form, command_args: e.target.value })} className="w-full bg-white border border-[#E5E7EB] rounded px-3 py-1.5 font-mono" />
            <div className="grid grid-cols-2 gap-2">
              <input placeholder="Columna Timestamp" value={form.col_ts} onChange={(e) => setForm({ ...form, col_ts: e.target.value })} className="bg-white border border-[#E5E7EB] rounded px-3 py-1.5 font-mono" />
              <input placeholder="Columna Ruta/Path" value={form.col_path} onChange={(e) => setForm({ ...form, col_path: e.target.value })} className="bg-white border border-[#E5E7EB] rounded px-3 py-1.5 font-mono" />
            </div>
            <button type="submit" className="w-full py-2 rounded bg-[#0B3DBA] hover:bg-[#092F96] text-white font-semibold">
              Guardar y Activar Plugin
            </button>
          </form>
        ) : (
          <div className="p-6 text-center space-y-3">
            <label className="block border-2 border-dashed border-[#E5E7EB] hover:border-amber-500 rounded-lg p-8 cursor-pointer">
              <Upload className="w-8 h-8 text-[#0B3DBA] mx-auto mb-2" />
              <div className="text-xs text-[#4B5563] font-semibold">Selecciona un archivo .yaml o .yml</div>
              <input type="file" accept=".yaml,.yml" onChange={handleFileUpload} className="hidden" />
            </label>
            {msg && <div className="text-xs text-emerald-400 font-mono">{msg}</div>}
          </div>
        )}
      </div>
    </div>
  );
};

