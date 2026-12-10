import React, { useEffect, useState } from "react";
import { Search, UserCheck } from "lucide-react";
import { api, CaseItem } from "../api/client";

interface TopBarProps {
  activeCase: CaseItem | null;
  cases?: CaseItem[];
  onSelectCase?: (c: CaseItem) => void;
  onOpenSearch?: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({ activeCase, cases = [], onSelectCase, onOpenSearch }) => {
  const [profileName, setProfileName] = useState("");

  useEffect(() => {
    api.getProfile().then((p) => setProfileName(p.full_name || "")).catch(() => {});
  }, [activeCase?.case_id]);

  const examinerDisplay = profileName || activeCase?.examiner || "Perito no configurado";

  return (
    <header className="h-14 bg-white border-b border-[#E5E7EB] px-6 flex items-center justify-between shrink-0">
      <div className="flex items-center gap-4">
        <img
          src="/praetor-logo.png"
          alt="PRAETOR DFIR"
          className="h-8 w-auto object-contain select-none"
        />
        {activeCase ? (
          <div className="flex items-center gap-2 pl-4 border-l border-[#E5E7EB]">
            <span className="font-mono text-xs px-2 py-0.5 rounded bg-[#EFF6FF] text-[#0B3DBA] border border-blue-200 font-semibold">
              {activeCase.case_number}
            </span>
            <span className="text-sm font-medium text-[#111827] truncate max-w-md">{activeCase.title}</span>
            {cases.length > 1 && onSelectCase && (
              <select
                value={activeCase.case_id}
                onChange={(e) => {
                  const found = cases.find((c) => c.case_id === e.target.value);
                  if (found) onSelectCase(found);
                }}
                className="ml-2 text-xs border border-[#D1D5DB] rounded px-2 py-1 bg-[#F9FAFB] text-[#374151]"
                title="Cambiar expediente activo"
              >
                {cases.map((c) => (
                  <option key={c.case_id} value={c.case_id}>
                    {c.case_number} · {c.title}
                  </option>
                ))}
              </select>
            )}
          </div>
        ) : (
          <span className="text-xs text-[#6B7280] pl-4 border-l border-[#E5E7EB]">Portal de Casos</span>
        )}
      </div>

      <div className="flex items-center gap-3 text-xs">
        {activeCase && onOpenSearch && (
          <button
            type="button"
            onClick={onOpenSearch}
            className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-[#F9FAFB] hover:bg-[#EFF6FF] text-[#4B5563] hover:text-[#0B3DBA] border border-[#E5E7EB] transition-colors"
            title="Buscador global unificado (Ctrl+K)"
          >
            <Search className="w-3.5 h-3.5" />
            <span>Buscar en caso...</span>
            <kbd className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white border border-[#D1D5DB] text-[#6B7280]">
              Ctrl+K
            </kbd>
          </button>
        )}
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#F9FAFB] text-[#111827] border border-[#E5E7EB] font-medium">
          <UserCheck className="w-3.5 h-3.5 text-[#0B3DBA]" />
          {examinerDisplay}
        </span>
      </div>
    </header>
  );
};
