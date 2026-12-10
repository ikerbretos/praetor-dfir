export interface CaseItem {
  case_id: string;
  case_number: string;
  title: string;
  description: string;
  requester: string;
  examiner: string;
  status: string;
  created_at_utc: string;
}

export interface EvidenceItem {
  evidence_id: string;
  name: string;
  source_path: string;
  evidence_type: string;
  size_bytes: number;
  md5: string;
  sha256: string;
  sha512: string;
  integrity_status: string;
  acquired_at_utc: string;
}

export interface ArtifactItem {
  id: number;
  artifact_type: string;
  source_module: string;
  timestamp_utc: string;
  path: string;
  name: string;
  user: string;
  host: string;
  summary: string;
  severity: string;
  raw_json: string;
}

export interface AlertItem {
  id: number;
  severity: string;
  rule_name: string;
  category: string;
  title: string;
  description: string;
  timestamp_utc: string;
}

export interface BookmarkItem {
  id: number;
  target_type: string;
  target_id: string;
  title: string;
  notes: string;
  tags: string;
  examiner: string;
  created_at_utc: string;
}

export interface PluginStatus {
  module_id: string;
  name: string;
  category: string;
  description: string;
  executable_name: string;
  download_url: string;
  is_available: boolean;
  resolved_path: string;
  version: string;
  is_enabled: boolean;
  github_repo?: string;
  asset_pattern?: string;
  install_method?: string;
  supported_host_os?: string[];
  supported_target_os?: string[];
}

export interface ModuleStatusItem extends PluginStatus {
  installed: boolean;
  installed_version: string;
  installed_version_short?: string;
  latest_version: string;
  latest_version_short?: string;
  update_available: boolean;
  can_install: boolean;
  host_supported: boolean;
  install_hint_windows: string;
  install_hint_linux: string;
  release_error?: string;
}

export interface ModulesStatusResponse {
  host_os: string;
  total: number;
  installed_count: number;
  updates_count: number;
  modules: ModuleStatusItem[];
}

export interface ModuleInstallProgressEvent {
  type: "module_install_progress";
  module_id: string;
  status: "downloading" | "extracting" | "completed" | "error";
  progress: number;
  downloaded_bytes: number;
  total_bytes: number;
  message: string;
  installed_version?: string;
  timestamp_utc: string;
}

export interface BatchInstallProgressEvent {
  type: "batch_install_progress";
  running: boolean;
  step: string;
  progress: number;
  current_module: string;
  current_name: string;
  current_index: number;
  total_count: number;
  completed_count: number;
  success_count: number;
  error_count: number;
  timestamp_utc: string;
}

export interface ModuleRunStateItem {
  module_id: string;
  name: string;
  status: "queued" | "running" | "completed" | "skipped" | "error";
  records_ingested: number;
  elapsed_seconds: number;
  error_message: string;
  skip_reason: string;
}

export interface AnalysisTaskEvent {
  timestamp: string;
  level: string;
  message: string;
}

export interface AnalysisStatusResponse {
  case_id: string;
  task_id: string;
  status: "idle" | "running" | "completed" | "error";
  current_module: string;
  current_module_name?: string;
  completed_modules: number;
  total_modules: number;
  total_artifacts: number;
  started_at: string;
  finished_at?: string;
  elapsed_seconds: number;
  message: string;
  error_detail?: string;
  module_states: Record<string, ModuleRunStateItem>;
  events: AnalysisTaskEvent[];
}

export interface SystemUpdateCheckResponse {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  published_at: string;
  release_notes: string;
  error?: string;
  checked_at: string;
}




export interface TimelineDensityResponse {
  granularity: "day" | "hour" | "minute";
  min_utc: string;
  max_utc: string;
  total_events: number;
  buckets: { bucket: string; start_utc: string; end_utc: string; count: number; high_count: number }[];
}

export interface TimelineEventItem {
  id: number;
  timestamp_utc: string;
  timestamp_iso: string;
  timestamp_madrid: string;
  delta_seconds: number | null;
  delta_label: string;
  is_anchor: boolean;
  category: string;
  artifact_type: string;
  module: string;
  severity: string;
  logical_path: string;
  summary: string;
  is_bookmarked: boolean;
}

export interface TimelineResponse {
  total: number;
  page: number;
  limit: number;
  anchor: { id: number; timestamp_utc: string; timestamp_madrid: string; category: string; artifact_type: string; logical_path: string; summary: string } | null;
  start_utc: string;
  end_utc: string;
  items: TimelineEventItem[];
}

export interface ArtifactTreeResponse {
  total: number;
  quick_filters: { bookmarked: number; high_severity: number };
  categories: {
    key: string;
    name: string;
    count: number;
    subtypes: { name: string; key: string; count: number }[];
  }[];
}

export interface ArtifactDetailResponse {
  id: number;
  timestamp_utc: string;
  timestamp_madrid: string;
  module: string;
  category: string;
  artifact_type: string;
  severity: string;
  logical_path: string;
  is_bookmarked: boolean;
  fields: { key: string; value: string }[];
  raw_content: string;
  email_id: number | null;
}

export interface EmailFolderNode {
  client: string;
  total: number;
  folders: { name: string; count: number }[];
}

export interface EmailSummaryItem {
  id: number;
  message_id: string;
  in_reply_to: string;
  from: string;
  to: string;
  subject: string;
  date_utc: string;
  folder: string;
  client: string;
  is_deleted: boolean;
  spoofing_alert: boolean;
  attachments_count: number;
  is_bookmarked: boolean;
  snippet: string;
}

export interface EmailDetail {
  id: number;
  from: string;
  to: string;
  cc: string;
  bcc: string;
  reply_to: string;
  return_path: string;
  subject: string;
  date_utc: string;
  raw_date: string;
  message_id: string;
  in_reply_to: string;
  mailer: string;
  source_path: string;
  folder: string;
  client: string;
  is_deleted: boolean;
  x_mozilla_status: string;
  spoofing_alert: boolean;
  spoof_reason: string;
  spf: string;
  dkim: string;
  dmarc: string;
  origin_ip: string;
  received_hops: { hop: number; ip: string; detail: string }[];
  headers_raw: Record<string, string>;
  body_text: string;
  body_html: string;
  attachments: { id: number; filename: string; size_bytes: number; mime_type: string; sha256: string; md5: string; is_suspicious: boolean; is_mime_mismatch?: boolean }[];
  thread_messages: { id: number; from: string; subject: string; date_utc: string }[];
  is_bookmarked: boolean;
}

export function formatApiError(raw: string, status: number): string {
  const txt = (raw || "").trim();
  if (!txt) return `Error HTTP ${status}`;
  try {
    const parsed = JSON.parse(txt) as { detail?: unknown; message?: unknown; error?: unknown };
    if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail.trim();
    if (Array.isArray(parsed.detail)) {
      const msgs = parsed.detail
        .map((item) => (typeof item === "object" && item && "msg" in item ? String((item as { msg: unknown }).msg) : String(item)))
        .filter(Boolean);
      if (msgs.length > 0) return msgs.join("; ");
    }
    if (typeof parsed.message === "string" && parsed.message.trim()) return parsed.message.trim();
    if (typeof parsed.error === "string" && parsed.error.trim()) return parsed.error.trim();
  } catch {
    // Respuesta no JSON
  }
  return txt;
}

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(formatApiError(err, res.status));
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

export const api = {
  listCases: () => req<CaseItem[]>("/api/cases"),
  updateCase: (caseId: string, data: Partial<CaseItem>) => req<CaseItem>(`/api/cases/${caseId}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteCase: (caseId: string) => req<void>(`/api/cases/${caseId}`, { method: "DELETE" }),
  getProfile: () => req<ExaminerProfile>("/api/profile"),
  getAiSettings: () => req<AISettings>("/api/settings/ai"),
  updateAiSettings: (data: AISettings) => req<AISettings>("/api/settings/ai", { method: "PUT", body: JSON.stringify(data) }),
  getOllamaModels: (url: string) => req<{ ok: boolean; models: { name: string; size_gb: number }[]; error?: string }>(`/api/ai/ollama-models?ollama_url=${encodeURIComponent(url)}`),
  testAiConnection: (data?: { ai_provider?: string; ai_model?: string; ai_base_url?: string; ai_api_key?: string }) =>
    req<{ ok: boolean; provider: string; model: string; latency_ms: number; reply?: string; error?: string }>("/api/ai/test", { method: "POST", body: JSON.stringify(data || {}) }),
  updateProfile: (data: ExaminerProfile) => req<ExaminerProfile>("/api/profile", { method: "PUT", body: JSON.stringify(data) }),
  pickPath: (mode: "file" | "dir") => req<{ path: string }>("/api/system/pick-path", { method: "POST", body: JSON.stringify({ mode }) }),
  createCase: (data: Partial<CaseItem>) => req<CaseItem>("/api/cases", { method: "POST", body: JSON.stringify(data) }),
  loadDemoCase: () => req<CaseItem>("/api/cases/demo", { method: "POST" }),
  listEvidences: (caseId: string) => req<EvidenceItem[]>(`/api/cases/${caseId}/evidences`),
  registerEvidence: (caseId: string, data: Record<string, string>) =>
    req<EvidenceItem>(`/api/cases/${caseId}/evidences`, { method: "POST", body: JSON.stringify(data) }),
  getAuditLogs: (caseId: string) => req<Record<string, unknown>[]>(`/api/cases/${caseId}/audit?limit=50`),
  getAnalysisStatus: (caseId: string) => req<AnalysisStatusResponse>(`/api/cases/${caseId}/analysis-status`),
  getFilesystemTree: (
    caseId: string,
    evidenceId = "",
    path = "/",
    partitionIndex?: number | null,
    vssIndex?: number | null,
  ) => {
    const sp = new URLSearchParams({ path });
    if (evidenceId && evidenceId !== "all") sp.set("evidence_id", evidenceId);
    if (partitionIndex !== undefined && partitionIndex !== null) sp.set("partition_index", String(partitionIndex));
    if (vssIndex !== undefined && vssIndex !== null) sp.set("vss_index", String(vssIndex));
    return req<FilesystemTreeResponse>(`/api/cases/${caseId}/filesystem/tree?${sp.toString()}`);
  },
  getFilesystemHex: (
    caseId: string,
    evidenceId: string,
    path: string,
    offset = 0,
    length = 4096,
    partitionIndex?: number | null,
    vssIndex?: number | null,
  ) => {
    const sp = new URLSearchParams({ evidence_id: evidenceId, path, offset: String(offset), length: String(length) });
    if (partitionIndex !== undefined && partitionIndex !== null) sp.set("partition_index", String(partitionIndex));
    if (vssIndex !== undefined && vssIndex !== null) sp.set("vss_index", String(vssIndex));
    return req<FilesystemHexResponse>(`/api/cases/${caseId}/filesystem/hex?${sp.toString()}`);
  },
  listMedia: (caseId: string, params: { evidence_id?: string; media_type?: string; limit?: number; offset?: number } = {}) => {
    const sp = new URLSearchParams();
    if (params.evidence_id && params.evidence_id !== "all") sp.set("evidence_id", params.evidence_id);
    if (params.media_type) sp.set("media_type", params.media_type);
    if (params.limit) sp.set("limit", String(params.limit));
    if (params.offset !== undefined) sp.set("offset", String(params.offset));
    return req<{ total: number; limit: number; offset: number; items: MediaItem[] }>(`/api/cases/${caseId}/media?${sp.toString()}`);
  },
  getMediaMetadata: (caseId: string, evidenceId: string, path: string) => {
    const sp = new URLSearchParams({ evidence_id: evidenceId, path });
    return req<MediaMetadataResponse>(`/api/cases/${caseId}/media/metadata?${sp.toString()}`);
  },
  getCaseDashboard: (caseId: string) => req<CaseDashboardResponse>(`/api/cases/${caseId}/dashboard`),
  getCaseStats: (caseId: string) => req<{ total_artifacts: number; critical_alerts: number; usb_count: number; deleted_count: number; target_os: string; os_label: string; hostname: string }>(`/api/cases/${caseId}/stats`),
  queryArtifacts: (caseId: string, params: Record<string, string | number | boolean>) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v !== undefined).map(([k, v]) => [k, String(v)]));
    return req<{ total: number; page: number; page_size: number; items: ArtifactItem[]; tab_counts?: Record<string, number>; available_modules?: { module_id: string; count: number }[] }>(`/api/cases/${caseId}/artifacts?${qs}`);
  },
  getTimelineDensity: (caseId: string, params: Record<string, string | number | boolean>) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v !== undefined).map(([k, v]) => [k, String(v)]));
    return req<TimelineDensityResponse>(`/api/cases/${caseId}/timeline/density?${qs}`);
  },
  queryTimeline: (caseId: string, params: Record<string, string | number | boolean>) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v !== undefined).map(([k, v]) => [k, String(v)]));
    return req<TimelineResponse>(`/api/cases/${caseId}/timeline?${qs}`);
  },
  queryAlerts: (caseId: string) => req<{ total: number; items: AlertItem[] }>(`/api/cases/${caseId}/alerts?page_size=100`),
  listBookmarks: (caseId: string) => req<BookmarkItem[]>(`/api/cases/${caseId}/bookmarks`),
  createBookmark: (caseId: string, data: Record<string, string>) =>
    req<BookmarkItem>(`/api/cases/${caseId}/bookmarks`, { method: "POST", body: JSON.stringify(data) }),
  updateBookmark: (caseId: string, id: number, data: Record<string, string>) =>
    req<BookmarkItem>(`/api/cases/${caseId}/bookmarks/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteBookmark: (caseId: string, id: number) =>
    req<void>(`/api/cases/${caseId}/bookmarks/${id}`, { method: "DELETE" }),
  listModules: () => req<PluginStatus[]>("/api/modules"),
  getModulesStatus: () => req<ModulesStatusResponse>("/api/modules/status"),
  checkModuleUpdates: () => req<ModulesStatusResponse>("/api/modules/check-updates", { method: "POST" }),
  installModule: (moduleId: string) => req<{ status: string; module_id: string }>(`/api/modules/${encodeURIComponent(moduleId)}/install`, { method: "POST" }),
  installAllModules: () => req<{ status: string; queued?: string[]; total?: number }>("/api/modules/install-all", { method: "POST" }),
  installModulesBatch: (module_ids: string[]) => req<{ status: string; queued: string[]; total: number }>("/api/modules/install-batch", { method: "POST", body: JSON.stringify({ module_ids }) }),
  getRecommendedModules: (osFamily: string) => req<{ os_family: string; recommended_modules: string[] }>(`/api/modules/recommended/${encodeURIComponent(osFamily)}`),
  checkSystemUpdate: (force = false) => req<SystemUpdateCheckResponse>(`/api/system/update-check${force ? "?force=true" : ""}`),
  getGithubSettings: () => req<{ github_token: string; has_token: boolean }>("/api/settings/github"),
  updateGithubSettings: (github_token: string) => req<{ github_token: string; has_token: boolean }>("/api/settings/github", { method: "PUT", body: JSON.stringify({ github_token }) }),
  getToolsStatus: () => req<{ host_os: string; tools: { module_id: string; name: string; description: string; supported_host_os: string[]; supported_target_os: string[]; installed: boolean; resolved_path: string; version: string; installed_version?: string; latest_version?: string; update_available?: boolean; can_install?: boolean; install_method?: string; github_repo?: string; download_url: string; install_hint: string }[] }>("/api/modules/tools/status"),
  reloadModules: () => req<{ reloaded: string[]; count: number }>("/api/modules/reload", { method: "POST" }),
  scanTools: () => req<{ scanned_files: number; updated_modules: string[]; installed_count: number }>("/api/modules/tools/auto-scan", { method: "POST" }),
  autoInstallTools: () => req<{ status: string }>("/api/modules/tools/auto-install", { method: "POST" }),
  getInstallStatus: () => req<{ running: boolean; step: string; progress: number; logs: string[]; installed_count: number; current_module?: string; current_name?: string; current_index?: number; total_count?: number; completed_count?: number; success_count?: number; error_count?: number; modules?: Record<string, ModuleInstallProgressEvent> }>("/api/modules/tools/install-status"),
  uploadCustomYaml: (filename: string, content: string) => req<{ status: string; module_id: string }>("/api/modules/custom/upload", { method: "POST", body: JSON.stringify({ filename, content }) }),
  configureModule: (moduleId: string, executable_path: string, is_enabled = true) =>
    req<PluginStatus>(`/api/modules/${moduleId}/config`, { method: "PUT", body: JSON.stringify({ executable_path, is_enabled }) }),
  runModules: (caseId: string, data: { evidence_path?: string; evidence_id?: string; selected_modules: string[]; actor: string }) =>
    req<{ status: string; task_id: string; selected_modules: string[] }>(`/api/cases/${caseId}/run-modules`, { method: "POST", body: JSON.stringify(data) }),
  correlateCase: (caseId: string) => req<{ alerts_generated: number }>(`/api/cases/${caseId}/correlate`, { method: "POST" }),
  generateAiSummary: (caseId: string, data: Record<string, string>) =>
    req<{ text: string; backend_used: string; warning?: string }>(`/api/cases/${caseId}/reports/ai-summary`, { method: "POST", body: JSON.stringify(data) }),
  getSummary: (caseId: string) => req<{ text: string }>(`/api/cases/${caseId}/reports/summary`),
  getArtifactsTree: (caseId: string, hideSystemNoise = false, evidenceId = "") => {
    const sp = new URLSearchParams({ hide_system_noise: String(hideSystemNoise) });
    if (evidenceId && evidenceId !== "all") sp.set("evidence_id", evidenceId);
    return req<ArtifactTreeResponse>(`/api/cases/${caseId}/artifacts/tree?${sp.toString()}`);
  },
  getArtifactDetail: (caseId: string, artifactId: number) =>
    req<ArtifactDetailResponse>(`/api/cases/${caseId}/artifacts/${artifactId}`),
  getEmailFolders: (caseId: string, evidenceId = "") => {
    const qs = evidenceId && evidenceId !== "all" ? `?evidence_id=${encodeURIComponent(evidenceId)}` : "";
    return req<{ tree: EmailFolderNode[]; counts: { all: number; deleted: number; attachments: number; spoofing: number; bookmarked: number } }>(`/api/cases/${caseId}/emails/folders${qs}`);
  },
  listEmails: (caseId: string, params: Record<string, string | number | boolean>) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v !== undefined).map(([k, v]) => [k, String(v)]));
    return req<{ total: number; page: number; limit: number; items: EmailSummaryItem[] }>(`/api/cases/${caseId}/emails?${qs}`);
  },
  getEmailDetail: (caseId: string, emailId: number) =>
    req<EmailDetail>(`/api/cases/${caseId}/emails/${emailId}`),
  toggleEmailBookmark: (caseId: string, emailId: number) =>
    req<{ email_id: number; is_bookmarked: boolean }>(`/api/cases/${caseId}/emails/${emailId}/bookmark`, { method: "POST" }),
  getConnectionsGraph: (
    caseId: string,
    params: {
      entity_types?: string;
      center_node_id?: string;
      depth?: number;
      min_weight?: number;
      max_nodes?: number;
      exclude_system_accounts?: boolean;
      q?: string;
      evidence_id?: string;
    } = {},
  ) => {
    const sp = new URLSearchParams();
    if (params.entity_types) sp.set("entity_types", params.entity_types);
    if (params.center_node_id) sp.set("center_node_id", params.center_node_id);
    if (params.depth) sp.set("depth", String(params.depth));
    if (params.min_weight) sp.set("min_weight", String(params.min_weight));
    if (params.max_nodes) sp.set("max_nodes", String(params.max_nodes));
    if (params.exclude_system_accounts !== undefined) {
      sp.set("exclude_system_accounts", String(params.exclude_system_accounts));
    }
    if (params.q) sp.set("q", params.q);
    if (params.evidence_id && params.evidence_id !== "all") sp.set("evidence_id", params.evidence_id);
    return req<ConnectionsGraphResponse>(`/api/cases/${caseId}/connections/graph?${sp.toString()}`);
  },
  getConnectionsEntities: (
    caseId: string,
    params: { entity_types?: string; exclude_system_accounts?: boolean; q?: string; limit?: number; evidence_id?: string } = {},
  ) => {
    const sp = new URLSearchParams();
    if (params.entity_types) sp.set("entity_types", params.entity_types);
    if (params.exclude_system_accounts !== undefined) {
      sp.set("exclude_system_accounts", String(params.exclude_system_accounts));
    }
    if (params.q) sp.set("q", params.q);
    if (params.limit) sp.set("limit", String(params.limit));
    if (params.evidence_id && params.evidence_id !== "all") sp.set("evidence_id", params.evidence_id);
    return req<ConnectionsEntitiesResponse>(`/api/cases/${caseId}/connections/entities?${sp.toString()}`);
  },
  getConnectionNode: (caseId: string, nodeId: string, excludeSystem = true, page = 1, pageSize = 50) =>
    req<ConnectionNodeDetailResponse>(
      `/api/cases/${caseId}/connections/node/${encodeURIComponent(nodeId)}?exclude_system_accounts=${excludeSystem}&page=${page}&page_size=${pageSize}`,
    ),
  getConnectionEdge: (caseId: string, edgeId: string, excludeSystem = true, page = 1, pageSize = 50) =>
    req<ConnectionEdgeDetailResponse>(
      `/api/cases/${caseId}/connections/edge/${encodeURIComponent(edgeId)}?exclude_system_accounts=${excludeSystem}&page=${page}&page_size=${pageSize}`,
    ),

  saveSummary: (caseId: string, text: string, actor = "perito") =>
    req<{ status: string }>(`/api/cases/${caseId}/reports/summary`, { method: "PUT", body: JSON.stringify({ text, actor }) }),
  verifyAuditChain: (caseId: string) => req<AuditVerifyResponse>(`/api/cases/${caseId}/audit/verify`),
  rebuildFts: (caseId: string) => req<{ status: string; artifacts_indexed: number; timeline_indexed: number }>(`/api/cases/${caseId}/search/rebuild-fts`, { method: "POST" }),
  globalSearch: (caseId: string, q: string, limit = 10) =>
    req<GlobalSearchResponse>(`/api/cases/${caseId}/search/global?q=${encodeURIComponent(q)}&limit=${limit}`),
  getFilesystemPartitions: (caseId: string, evidenceId = "") => {
    const qs = evidenceId ? `?evidence_id=${encodeURIComponent(evidenceId)}` : "";
    return req<{ evidence_id: string; is_image: boolean; partitions: FilesystemPartitionItem[] }>(`/api/cases/${caseId}/filesystem/partitions${qs}`);
  },
  unlockBitlockerPartition: (caseId: string, data: { evidence_id: string; partition_index: number; recovery_key: string; actor?: string }) =>
    req<{ status: string; unlocked: boolean; partition_index: number }>(`/api/cases/${caseId}/filesystem/unlock`, { method: "POST", body: JSON.stringify(data) }),
  listVssSnapshots: (caseId: string, evidenceId = "", partitionIndex = 0) => {
    const sp = new URLSearchParams({ partition_index: String(partitionIndex) });
    if (evidenceId) sp.set("evidence_id", evidenceId);
    return req<{ evidence_id: string; partition_index: number; snapshots: VssSnapshotItem[] }>(`/api/cases/${caseId}/filesystem/vss?${sp.toString()}`);
  },
  listTimestamps: (caseId: string) => req<TimestampSealItem[]>(`/api/cases/${caseId}/timestamps`),
  sealTimestamp: (caseId: string, data: { target_type: string; tsa_url?: string; actor?: string }) =>
    req<TimestampSealItem>(`/api/cases/${caseId}/timestamps/seal`, { method: "POST", body: JSON.stringify(data) }),
  getTsaSettings: () => req<{ tsa_url: string }>("/api/settings/tsa"),
  updateTsaSettings: (tsa_url: string) => req<{ tsa_url: string }>("/api/settings/tsa", { method: "PUT", body: JSON.stringify({ tsa_url }) }),
};

export interface AuditVerifyResponse {
  valid: boolean;
  total_entries: number;
  verified_entries: number;
  broken_at_id: number | null;
  last_hash: string;
}

export interface TimestampSealItem {
  id: number;
  target_type: string;
  target_name: string;
  sha256_hash: string;
  tsa_url: string;
  tsr_path: string;
  timestamp_utc: string;
  status: string;
  tsr_exists?: boolean;
  tsr_filename?: string;
}

export interface GlobalSearchHit {
  id: number | string;
  kind: "artifact" | "email" | "timeline" | "bookmark" | "evidence";
  title: string;
  subtitle: string;
  snippet: string;
  timestamp_utc: string;
  severity?: string;
  evidence_id?: string;
  artifact_id?: number | null;
}

export interface GlobalSearchResponse {
  query: string;
  total_count: number;
  groups: {
    artifacts: GlobalSearchHit[];
    emails: GlobalSearchHit[];
    timeline: GlobalSearchHit[];
    bookmarks: GlobalSearchHit[];
    evidences: GlobalSearchHit[];
  };
}

export interface FilesystemPartitionItem {
  partition_index: number;
  offset: number;
  size: number;
  encrypted: boolean;
  encryption_type: string | null;
  unlocked: boolean;
  fs_label: string;
}

export interface VssSnapshotItem {
  vss_index: number;
  copy_id: string;
  created_utc: string;
  created_madrid: string;
  volume_size: number;
}



export interface ExaminerProfile {
  full_name: string;
  collegiate_number: string;
  qualification: string;
  company: string;
  city: string;
  email: string;
}





export interface AISettings {
  ai_provider: string;
  ai_model: string;
  ai_api_key: string;
  ai_base_url: string;
  mode?: string;
  model_name?: string;
  ollama_url?: string;
  gguf_path?: string;
  has_api_key?: boolean;
}







export type ConnectionEntityType = "user" | "email" | "file" | "domain" | "network_device";

export interface ConnectionNodeItem {
  id: string;
  label: string;
  type: ConnectionEntityType;
  degree: number;
  total_artifacts: number;
}

export interface ConnectionEdgeItem {
  id: string;
  source: string;
  target: string;
  relation_type: string;
  weight: number;
  artifact_count: number;
}

export interface ConnectionsGraphResponse {
  nodes: ConnectionNodeItem[];
  edges: ConnectionEdgeItem[];
  stats: {
    total_nodes: number;
    total_edges: number;
    by_type: Record<string, number>;
  };
}

export interface ConnectionsEntitiesResponse {
  entities: ConnectionNodeItem[];
  total: number;
  counts_by_type: Record<string, number>;
}

export interface ConnectionEvidenceItem {
  id: number;
  timestamp_utc: string;
  timestamp_madrid: string;
  category: string;
  artifact_type: string;
  artifact_id: string;
  logical_path: string;
  summary: string;
  email_id: number | null;
}

export interface ConnectionNodeDetailResponse {
  node: ConnectionNodeItem;
  neighbors_by_relation: Record<
    string,
    { id: string; label: string; type: ConnectionEntityType; weight: number; direction: "incoming" | "outgoing" }[]
  >;
  evidences: ConnectionEvidenceItem[];
  total_evidences: number;
  page: number;
  page_size: number;
}

export interface ConnectionEdgeDetailResponse {
  edge: {
    id: string;
    relation_type: string;
    weight: number;
    source: { id: string; label: string; type: ConnectionEntityType };
    target: { id: string; label: string; type: ConnectionEntityType };
  };
  evidences: ConnectionEvidenceItem[];
  total_evidences: number;
  page: number;
  page_size: number;
}


export interface DashboardUserItem {
  name: string;
  kind: "active" | "deleted" | "system";
  last_seen_madrid?: string;
}

export interface DashboardEvidenceItem {
  evidence_id: string;
  filename: string;
  name: string;
  source_path: string;
  evidence_type: string;
  size_bytes: number;
  sha256: string;
  integrity_status: string;
  os_family: string;
  os_label: string;
  os_version: string;
  filesystem: string;
  hostname: string;
  architecture?: string;
  timezone?: string;
  last_activity_madrid?: string;
  users: DashboardUserItem[];
}

export interface DashboardCategoryItem {
  key: string;
  name: string;
  count: number;
  subtypes: { name: string; key: string; count: number }[];
}

export interface DashboardAlertItem {
  id: number;
  severity: string;
  rule_name: string;
  category: string;
  title: string;
  description: string;
  occurrences: number;
  first_seen_utc: string;
  first_seen_madrid: string;
  acknowledged: boolean;
}

export interface DashboardAuditItem {
  id: number;
  timestamp_utc: string;
  timestamp_madrid: string;
  actor: string;
  action: string;
  module: string;
  status: string;
  details_json: string;
}

export interface CaseDashboardResponse {
  case_info: {
    case_id: string;
    case_code: string;
    title: string;
    created_at: string;
    investigator: string;
    total_artifacts: number;
    bookmarked_count: number;
    unique_alerts_count: number;
    critical_high_alerts_count: number;
  };
  evidences: DashboardEvidenceItem[];
  categories_summary: DashboardCategoryItem[];
  alerts: DashboardAlertItem[];
  audit_log: DashboardAuditItem[];
}


export interface FilesystemEntry {
  name: string;
  path: string;
  type: "dir" | "file";
  size: number;
  extension: string;
  modified_utc: string;
  accessed_utc: string;
  created_utc: string;
}

export interface FilesystemTreeResponse {
  evidence_id: string;
  path: string;
  source_mode: string;
  entries: FilesystemEntry[];
}

export interface FilesystemHexResponse {
  evidence_id: string;
  path: string;
  name: string;
  total_size: number;
  offset: number;
  length: number;
  sha256: string;
  sha256_scope: string;
  modified_utc: string;
  hex_lines: { offset: string; hex: string; ascii: string }[];
  strings: string[];
}


export interface MediaItem {
  evidence_id: string;
  name: string;
  path: string;
  extension: string;
  media_type: "image" | "video";
  size_bytes: number;
}

export interface MediaMetadataResponse {
  evidence_id: string;
  name: string;
  path: string;
  size_bytes: number;
  sha256: string;
  width: number | null;
  height: number | null;
  exif: Record<string, string>;
  gps: { lat: number; lon: number } | null;
  extractor: string;
}

const EMAIL_EXT_MAP: Record<string, string> = {
  ".pst": "outlook_pst",
  ".ost": "outlook_ost",
  ".msg": "outlook_msg",
  ".eml": "email_eml",
  ".emlx": "email_emlx",
  ".mbox": "email_mbox",
  ".olm": "outlook_olm",
};

export function inferEvidenceType(nameOrPath: string, isDir = false): string {
  if (isDir) return "folder";
  const lower = nameOrPath.trim().toLowerCase();
  for (const [ext, typeName] of Object.entries(EMAIL_EXT_MAP)) {
    if (lower.endsWith(ext)) return typeName;
  }
  if (lower.endsWith(".e01") || lower.endsWith(".ex01")) return "E01";
  if (lower.endsWith(".aff4")) return "AFF4";
  if (lower.endsWith(".vmdk")) return "VMDK";
  if (lower.endsWith(".vhdx")) return "VHDX";
  if (lower.endsWith(".mem") || lower.endsWith(".dmp")) return "memory_dump";
  return "raw";
}

export function isEmailEvidence(ev: Pick<EvidenceItem, "evidence_type" | "source_path" | "name"> | undefined | null): boolean {
  if (!ev) return false;
  const emailTypes = new Set(Object.values(EMAIL_EXT_MAP));
  if (emailTypes.has((ev.evidence_type || "").toLowerCase())) return true;
  const combined = `${ev.source_path || ""} ${ev.name || ""}`.toLowerCase();
  return Object.keys(EMAIL_EXT_MAP).some((ext) => combined.trim().endsWith(ext) || ev.name?.toLowerCase().endsWith(ext));
}
