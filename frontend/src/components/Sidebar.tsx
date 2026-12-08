import React from "react";
import {
  Activity,
  Bookmark,
  Clock,
  Cpu,
  FileText,
  FolderKanban,
  HardDrive,
  Image as ImageIcon,
  Mail,
  Network,
  LayoutDashboard,
  SearchCode,
  Settings,
} from "lucide-react";

export type ViewId =
  | "cases"
  | "dashboard"
  | "modules"
  | "explorer"
  | "emails"
  | "timeline"
  | "connections"
  | "filesystem"
  | "media"
  | "bookmarks"
  | "reports"
  | "settings";

const NAV_ITEMS: { id: ViewId; label: string; icon: React.ReactNode }[] = [
  { id: "cases", label: "Gestor de Casos", icon: <FolderKanban className="w-4 h-4" /> },
  { id: "dashboard", label: "Dashboard del Caso", icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: "modules", label: "Ingesta y Módulos", icon: <Cpu className="w-4 h-4" /> },
  { id: "explorer", label: "Explorador Artefactos", icon: <SearchCode className="w-4 h-4" /> },
  { id: "emails", label: "Visor de Correo", icon: <Mail className="w-4 h-4" /> },
  { id: "timeline", label: "Línea de Tiempo", icon: <Clock className="w-4 h-4" /> },
  { id: "connections", label: "Conexiones", icon: <Network className="w-4 h-4" /> },
  { id: "filesystem", label: "Sistema de Archivos", icon: <HardDrive className="w-4 h-4" /> },
  { id: "media", label: "Galería Multimedia", icon: <ImageIcon className="w-4 h-4" /> },
  { id: "bookmarks", label: "Marcadores Perito", icon: <Bookmark className="w-4 h-4" /> },
  { id: "reports", label: "Generar Informe", icon: <FileText className="w-4 h-4" /> },
  { id: "settings", label: "Configuración", icon: <Settings className="w-4 h-4" /> },
];

interface SidebarProps {
  activeView: ViewId;
  onSelect: (v: ViewId) => void;
  hasActiveCase: boolean;
}

export const Sidebar: React.FC<SidebarProps> = ({ activeView, onSelect, hasActiveCase }) => {
  return (
    <aside className="w-60 bg-white border-r border-[#E5E7EB] flex flex-col shrink-0">
      <nav className="flex-1 py-3 space-y-0.5 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const disabled = !hasActiveCase && item.id !== "cases" && item.id !== "settings";
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              disabled={disabled}
              onClick={() => onSelect(item.id)}
              className={`w-full flex items-center gap-3 px-4 py-2.5 text-xs font-medium transition-colors border-l-[3px] ${
                active
                  ? "bg-[#EFF6FF] text-[#0B3DBA] border-[#0B3DBA]"
                  : "text-[#4B5563] border-transparent hover:bg-[#F9FAFB] hover:text-[#111827]"
              } ${disabled ? "opacity-40 cursor-not-allowed" : ""}`}
            >
              <span className={active ? "text-[#0B3DBA]" : "text-[#6B7280]"}>{item.icon}</span>
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>


    </aside>
  );
};
