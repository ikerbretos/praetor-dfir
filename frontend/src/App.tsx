import React, { useEffect, useState } from "react";
import { CaseItem, api } from "./api/client";
import { AuditFooter } from "./components/AuditFooter";
import { Sidebar, ViewId } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { BookmarksView } from "./views/BookmarksView";
import { CasesView } from "./views/CasesView";
import { ConnectionsView } from "./views/ConnectionsView";
import { DashboardView } from "./views/DashboardView";
import { ExplorerView } from "./views/ExplorerView";
import { EmailsView } from "./views/EmailsView";
import { FileSystemView } from "./views/FileSystemView";
import { MediaGalleryView } from "./views/MediaGalleryView";
import { ModulesView } from "./views/ModulesView";
import { ReportsView } from "./views/ReportsView";
import { SettingsView } from "./views/SettingsView";
import { TimelineView } from "./views/TimelineView";

export function App() {
  const [activeView, setActiveView] = useState<ViewId>("cases");
  const [timelineAnchorId, setTimelineAnchorId] = useState<number | null>(null);
  const [connectionsQuery, setConnectionsQuery] = useState<string>("");
  const [explorerQuery, setExplorerQuery] = useState<string>("");
  const [activeCase, setActiveCase] = useState<CaseItem | null>(null);
  const [casesList, setCasesList] = useState<CaseItem[]>([]);
  const [explorerCategory, setExplorerCategory] = useState<string>("");
  const [explorerHighSev, setExplorerHighSev] = useState<boolean>(false);

  useEffect(() => {
    api.listCases().then((cases) => {
      setCasesList(cases);
      if (cases.length > 0) {
        setActiveCase(cases[0]);
      }
    }).catch(() => {});
  }, []);

  const handleSelectCase = (c: CaseItem) => {
    setActiveCase(c);
    setActiveView("dashboard");
  };

  return (
    <div className="h-screen bg-[#F3F4F6] text-[#111827] flex flex-col overflow-hidden">
      <TopBar activeCase={activeCase} cases={casesList} onSelectCase={handleSelectCase} />
      <div className="flex-1 flex min-h-0">
        <Sidebar activeView={activeView} onSelect={setActiveView} hasActiveCase={!!activeCase} />
        <div className="flex-1 flex flex-col min-w-0">
          <main className="flex-1 p-6 overflow-y-auto">
            {activeView === "cases" && <CasesView activeCase={activeCase} onSelectCase={handleSelectCase} />}
            {activeView === "dashboard" && activeCase && <DashboardView
              activeCase={activeCase}
              onOpenExplorer={(opts) => {
                setExplorerCategory(opts?.category || "");
                setExplorerHighSev(Boolean(opts?.highSev));
                setExplorerQuery(opts?.q || "");
                setActiveView("explorer");
              }}
              onOpenBookmarks={() => setActiveView("bookmarks")}
              onOpenConnections={(q) => { setConnectionsQuery(q); setActiveView("connections"); }}
              onOpenTimeline={() => setActiveView("timeline")}
            />}
            {activeView === "modules" && activeCase && <ModulesView activeCase={activeCase} onOpenExplorer={() => setActiveView("explorer")} onOpenEmails={() => setActiveView("emails")} />}
            {activeView === "explorer" && activeCase && <ExplorerView activeCase={activeCase} initialQuery={explorerQuery} initialCategory={explorerCategory} initialHighSev={explorerHighSev} onClearInitialQuery={() => { setExplorerQuery(""); setExplorerCategory(""); setExplorerHighSev(false); }} onOpenEmail={() => setActiveView("emails")} onOpenTimeline={(id) => { setTimelineAnchorId(id); setActiveView("timeline"); }} onOpenConnections={(q) => { setConnectionsQuery(q); setActiveView("connections"); }} />}
            {activeView === "emails" && activeCase && <EmailsView activeCase={activeCase} onNavigateModules={() => setActiveView("modules")} onOpenTimeline={(id) => { setTimelineAnchorId(id); setActiveView("timeline"); }} onOpenConnections={(q) => { setConnectionsQuery(q); setActiveView("connections"); }} />}
            {activeView === "timeline" && activeCase && <TimelineView activeCase={activeCase} initialAnchorId={timelineAnchorId} onClearInitialAnchor={() => setTimelineAnchorId(null)} onOpenEmail={() => setActiveView("emails")} />}
            {activeView === "connections" && activeCase && <ConnectionsView activeCase={activeCase} initialQuery={connectionsQuery} onClearInitialQuery={() => setConnectionsQuery("")} onSearchInExplorer={(q) => { setExplorerQuery(q); setActiveView("explorer"); }} onOpenEmail={() => setActiveView("emails")} onOpenTimeline={(id) => { setTimelineAnchorId(id); setActiveView("timeline"); }} />}
            {activeView === "filesystem" && activeCase && <FileSystemView activeCase={activeCase} />}
            {activeView === "media" && activeCase && <MediaGalleryView activeCase={activeCase} />}
            {activeView === "bookmarks" && activeCase && <BookmarksView activeCase={activeCase} />}
            {activeView === "reports" && activeCase && <ReportsView activeCase={activeCase} />}
            {activeView === "settings" && <SettingsView />}
          </main>
          <AuditFooter activeCase={activeCase} />
        </div>
      </div>
    </div>
  );
}

export default App;
