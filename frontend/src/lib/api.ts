export interface Persona {
  id: string;
  tenant_id: string;
  tenant_name: string;
  email: string;
  full_name: string;
  role: string;
  team_id: string | null;
}

export interface TaxonomyCatalog {
  domains: string[];
  surfaces: string[];
  origins: string[];
  issue_types: string[];
  impacts: string[];
  scan_categories: string[];
  stages: string[];
  roles: string[];
}

export interface EvidenceCitation {
  id: string;
  source: string;
  sha256: string;
  excerpt: string;
}

export interface ApprovalItem {
  id: string;
  action_summary: string;
  rollback_plan: string;
  disruptive: boolean;
  requester_id: string;
  status: string;
  approver_id: string | null;
  decision_note: string | null;
}

export interface FindingRecord {
  id: string;
  tenant_id: string;
  title: string;
  asset_id: string;
  primary_domain: string;
  secondary_domains: string[];
  surfaces: string[];
  threat_origin: string;
  mitre_techniques: string[];
  issue_type: string;
  business_impact: "critical" | "high" | "medium" | "low";
  raci: Record<string, string>;
  scan_category: string;
  lifecycle_stage: string;
  owner_team_id: string | null;
  risk_score: number;
  risk_confidence: number;
  sla_hours_remaining: number;
  source_scanner: string;
  ocsf_class_uid: number;
  root_cause: string;
  recommended_fix: string;
  ownership_graph_path: string[];
  evidence_citations: EvidenceCitation[];
  compliance_controls: string[];
  verified_rescan: boolean;
  asset?: {
    id: string;
    name: string;
    asset_type: string;
    business_service: string;
    environment: string;
    internet_exposed: boolean;
    data_classification: string;
    owner_resolution_source: string;
  };
  approvals?: ApprovalItem[];
}

export interface MetricsSummary {
  total_findings: number;
  critical_count: number;
  ownership_coverage_pct: number;
  verified_closure_pct: number;
  sla_compliance_pct: number;
  by_domain: Record<string, number>;
  by_issue_type: Record<string, number>;
  by_stage: Record<string, number>;
}

export interface AuditEventRecord {
  id: string;
  seq: number;
  tenant_id: string;
  actor_id: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  detail: Record<string, unknown>;
  created_iso: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  tenant_id: string;
  checked_count: number;
  head_hash: string;
  broken_at_seq: number | null;
}

const API_BASE = "/api/v1";

async function apiRequest<T>(path: string, token: string | null, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(typeof body.detail === "string" ? body.detail : `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export const api = {
  getTaxonomy: () => apiRequest<TaxonomyCatalog>("/taxonomy", null),
  getPersonas: () => apiRequest<Persona[]>("/auth/personas", null),
  exchangeToken: (userId: string) =>
    apiRequest<{ access_token: string; user: Persona }>("/auth/token", null, {
      method: "POST",
      body: JSON.stringify({ user_id: userId }),
    }),
  listFindings: (token: string, query: URLSearchParams) => {
    const qs = query.toString();
    return apiRequest<FindingRecord[]>(`/findings${qs ? `?${qs}` : ""}`, token);
  },
  getFinding360: (token: string, id: string) => apiRequest<FindingRecord>(`/findings/${id}`, token),
  verifyFinding: (token: string, id: string) =>
    apiRequest<FindingRecord>(`/findings/${id}/verify`, token, { method: "POST" }),
  updateStage: (token: string, id: string, stage: string, note: string) =>
    apiRequest<FindingRecord>(`/findings/${id}/stage`, token, {
      method: "PATCH",
      body: JSON.stringify({ stage, note }),
    }),
  decideApproval: (token: string, approvalId: string, decision: "APPROVED" | "REJECTED", note: string) =>
    apiRequest<{ id: string; status: string }>(`/approvals/${approvalId}/decide`, token, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),
  getMetrics: (token: string) => apiRequest<MetricsSummary>("/metrics/summary", token),
  listAuditEvents: (token: string) => apiRequest<AuditEventRecord[]>("/audit/events", token),
  verifyAuditChain: (token: string) =>
    apiRequest<AuditVerifyResult>("/audit/verify", token, { method: "POST" }),
};
