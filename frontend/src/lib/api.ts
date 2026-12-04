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
  fingerprint?: string | null;
  occurrence_count?: number;
  risk_explanation?: RiskEvaluationPayload;
  matched_threat_actors?: Array<{
    actor_name: string;
    active_campaign: string;
    matched_techniques: string[];
  }>;
  cve_intelligence?: Array<{
    cve_id: string;
    cvss_base: number;
    epss_score: number;
    in_cisa_kev: boolean;
    kev_due_date: string | null;
    summary: string;
  }>;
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

export interface GraphNodeRecord {
  id: string;
  node_type: "finding" | "asset" | "service" | "team" | string;
  ref_id: string | null;
  label: string;
  criticality: "critical" | "high" | "medium" | "low";
  metadata: Record<string, unknown>;
}

export interface GraphEdgeRecord {
  id: string;
  source_id: string;
  target_id: string;
  edge_type: string;
  provenance_source: string;
  evidence_id: string | null;
  confidence: number;
}

export interface SubgraphPayload {
  root_id: string;
  max_hops: number;
  nodes: GraphNodeRecord[];
  edges: GraphEdgeRecord[];
  owner_paths: string[];
  blast_radius_services: string[];
}

export interface AssetSummaryRecord {
  id: string;
  tenant_id: string;
  name: string;
  asset_type: string;
  business_service: string;
  business_unit_id: string;
  business_unit_name: string;
  criticality_tier: string;
  owner_team_id: string | null;
  owner_team_name: string | null;
  owner_resolution_source: string;
  environment: string;
  internet_exposed: boolean;
  data_classification: string;
  open_findings_count: number;
  max_risk_score: number;
}

export interface Asset360Record extends AssetSummaryRecord {
  findings: Array<{
    id: string;
    title: string;
    primary_domain: string;
    issue_type: string;
    business_impact: "critical" | "high" | "medium" | "low";
    risk_score: number;
    lifecycle_stage: string;
    verified_rescan: boolean;
  }>;
  compliance_controls: string[];
  subgraph: SubgraphPayload;
}

export interface WeakLinkRecord {
  asset_id: string;
  asset_name: string;
  business_service: string;
  internet_exposed: boolean;
  open_findings_count: number;
  max_risk_score: number;
  collapsed_attack_paths: number;
  impacted_services: string[];
  headline: string;
}

export interface GraphOverviewPayload {
  tenant_id: string;
  nodes: GraphNodeRecord[];
  edges: GraphEdgeRecord[];
  weak_links: WeakLinkRecord[];
}

export interface ConnectorSummary {
  id: string;
  connector_key: string;
  display_name: string;
  mode: string;
  scan_category: string;
  ocsf_class_uid: number;
  status: string;
  ingested_total: number;
  deduped_total: number;
  error_total: number;
  last_sync_iso: string | null;
}

export interface ScanCentrePayload {
  tenant_id: string;
  total_eligible_assets: number;
  scanned_assets_count: number;
  unscanned_blind_spots_count: number;
  scan_coverage_pct: number;
  connectors: ConnectorSummary[];
  blind_spot_assets: Array<{
    asset_id: string;
    name: string;
    business_service: string;
    environment: string;
    owner_team_id: string | null;
  }>;
  dlq_errors: Array<{
    id: string;
    connector_key: string;
    error_reason: string;
    payload_sha256: string;
    raw_excerpt: string;
    created_iso: string;
  }>;
}

export interface IngestResult {
  status: string;
  finding_id?: string;
  fingerprint?: string;
  occurrence_count?: number;
  dlq_id?: string;
  reason?: string;
}

export interface RiskFactorBreakdown {
  key: string;
  label: string;
  weight: number;
  normalized_value: number;
  weighted_points: number;
}

export interface RiskEvaluationPayload {
  score: number;
  base_score: number;
  band: "critical" | "high" | "medium" | "low";
  confidence: number;
  override_applied: boolean;
  override_reason: string | null;
  factors: RiskFactorBreakdown[];
}

export interface RiskSimulationInput {
  cvss_base: number;
  epss_score: number;
  in_cisa_kev: boolean;
  internet_exposed: boolean;
  criticality_tier: string;
  data_classification: string;
  has_compensating_control: boolean;
  reachable_services_count: number;
  issue_type: string;
  regulatory_residency_trigger: boolean;
}

export interface ThreatIntelOverviewPayload {
  tenant_id: string;
  correlated_incidents: Array<{
    id: string;
    title: string;
    attributed_actor: string;
    finding_ids: string[];
    mitre_chain: string[];
    severity: "critical" | "high" | "medium" | "low";
    blast_radius_summary: string;
  }>;
  adversary_exposures: Array<{
    id: string;
    actor_name: string;
    origin_profile: string;
    active_campaign: string;
    description: string;
    techniques: string[];
    exposed_findings_count: number;
    exposed_findings: Array<{ id: string; title: string; risk_score: number }>;
  }>;
  mitre_heatmap: Array<{
    technique_id: string;
    open_findings_count: number;
    domains: string[];
    finding_ids: string[];
  }>;
  kev_epss_watchlist: Array<{
    cve_id: string;
    cvss_base: number;
    epss_score: number;
    in_cisa_kev: boolean;
    kev_due_date: string | null;
    affected_product: string;
    summary: string;
  }>;
}

export interface RemediationOverviewPayload {
  tenant_id: string;
  playbooks: Array<{
    id: string;
    code: string;
    name: string;
    version: number;
    status: string;
    target_domain: string;
    target_issue_type: string;
    steps: string[];
    rollback_instruction: string;
    author_id: string;
    approver_id: string | null;
    executions_count: number;
    verified_success_rate: number;
  }>;
  plans: Array<{
    id: string;
    finding_id: string;
    playbook_id: string | null;
    assigned_team_id: string | null;
    assigned_user_id: string;
    assigned_user_name: string;
    status: string;
    blocker_reason: string | null;
    prevention_control: string;
    external_tickets: Array<{
      id: string;
      provider: string;
      external_key: string;
      sync_status: string;
    }>;
  }>;
  escalations: Array<{
    id: string;
    finding_id: string;
    level: string;
    escalated_to: string;
    reason: string;
    created_iso: string;
  }>;
}

export interface MasterTaxonomyPayload {
  scope_metrics: Record<string, number>;
  hierarchy: Array<{
    l1_domain: string;
    l1_label: string;
    l2_subcategory: string;
    l3_capability: string;
    l4_issue: string;
    l5_tools: string[];
    default_owner: string;
  }>;
}

export interface AgentRunRecord {
  id: string;
  finding_id: string;
  model_id: string;
  prompt_version: string;
  status: string;
  pii_redacted_count: number;
  injection_blocked: boolean;
  sanitized_log_preview: string;
  triage_verdict: string;
  root_cause_narrative: string;
  remediation_draft: string;
  matched_playbook_code: string | null;
  confidence: number;
  citations: Array<{ kind: string; ref_id: string; summary: string }>;
  citation_valid: boolean;
  token_count: number;
  cost_usd: number;
  created_by: string;
  created_iso: string;
}

export interface AiGovernancePayload {
  tenant_id: string;
  scorecard: {
    total_runs: number;
    citation_validity_pct: number;
    recommendation_acceptance_pct: number;
    false_positive_rate_pct: number;
    injections_blocked_count: number;
    pii_redactions_total: number;
    total_tokens: number;
    total_cost_usd: number;
  };
  models: Array<{
    id: string;
    model_name: string;
    provider: string;
    hosting_region: string;
    dpdp_approved: boolean;
    prompt_version: string;
    allowed_tools: string[];
    status: string;
  }>;
  recent_runs: AgentRunRecord[];
  feedback_loop: Array<{
    id: string;
    finding_id: string;
    analyst_id: string;
    verdict: string;
    recommendation_accepted: boolean;
    reason: string;
  }>;
}

export interface GovernanceOverviewPayload {
  tenant_id: string;
  frameworks: Array<{
    framework: string;
    total_controls: number;
    compliant_controls: number;
    drifting_controls: number;
    posture_pct: number;
  }>;
  controls: Array<{
    control_code: string;
    framework: string;
    title: string;
    domain_category: string;
    status: "COMPLIANT" | "DRIFTING";
    open_finding_ids: string[];
  }>;
  exceptions: Array<{
    id: string;
    finding_id: string;
    requester_id: string;
    approver_id: string | null;
    justification: string;
    compensating_controls: string[];
    duration_days: number;
    expires_iso: string;
    status: string;
  }>;
  breach_clocks: Array<{
    id: string;
    finding_id: string;
    obligation_code: string;
    authority_name: string;
    window_hours: number;
    hours_remaining: number;
    dsr_impacted_subjects: number;
    status: string;
  }>;
}

export interface CustodyManifestPayload {
  manifest_id: string;
  tenant_id: string;
  framework_filter: string;
  generated_iso: string;
  generated_by: string;
  audit_chain_valid: boolean;
  audit_checked_blocks: number;
  audit_head_hash: string;
  evidence_count: number;
  manifest_sha256: string;
  hmac_signature: string;
  evidence_records: Array<{
    finding_id: string;
    lifecycle_stage: string;
    verified_rescan: boolean;
    evidence_id: string;
    source: string;
    sha256: string;
  }>;
}

export interface TaxonomyEnginePayload {
  scope_metrics: Record<string, number>;
  modules: Array<{
    domain: string;
    label: string;
    submodules: string[];
    open_findings_count: number;
    playbooks_count: number;
    controls_count: number;
  }>;
  capabilities_l3: string[];
  operational_patterns_l4: Array<{
    category: string;
    problem: string;
    detection: string;
    owner: string;
    solution: string;
  }>;
  tools_l5: string[];
}

export interface OpsStatusPayload {
  status: string;
  tenant_id: string;
  residency_region: string;
  database_healthy: boolean;
  audit_chain_valid: boolean;
  audit_blocks: number;
  degraded_mode_ready: boolean;
  nfr_targets: {
    p95_read_ms_budget: number;
    rpo_minutes: number;
    rto_minutes: number;
  };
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
  listAssets: (token: string, unownedOnly = false) =>
    apiRequest<AssetSummaryRecord[]>(`/assets${unownedOnly ? "?unowned_only=true" : ""}`, token),
  getAsset360: (token: string, assetId: string) => apiRequest<Asset360Record>(`/assets/${assetId}`, token),
  getFindingGraph: (token: string, findingId: string, maxHops = 3) =>
    apiRequest<SubgraphPayload>(`/findings/${findingId}/graph?max_hops=${maxHops}`, token),
  getGraphOverview: (token: string) => apiRequest<GraphOverviewPayload>("/graph/overview", token),
  getScanCentre: (token: string) => apiRequest<ScanCentrePayload>("/connectors/centre", token),
  ingestScan: async (token: string, connectorKey: string, payload: Record<string, unknown>): Promise<IngestResult> => {
    const res = await fetch(`${API_BASE}/ingest/${connectorKey}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload),
    });
    return (await res.json()) as IngestResult;
  },
  getThreatIntelOverview: (token: string) =>
    apiRequest<ThreatIntelOverviewPayload>("/threat-intel/overview", token),
  simulateRisk: (token: string, input: RiskSimulationInput) =>
    apiRequest<RiskEvaluationPayload>("/risk/simulate", token, {
      method: "POST",
      body: JSON.stringify(input),
    }),
  getMasterTaxonomy: () => apiRequest<MasterTaxonomyPayload>("/taxonomy/hierarchy", null),
  getRemediationOverview: (token: string) =>
    apiRequest<RemediationOverviewPayload>("/remediation/overview", token),
  publishPlaybook: (token: string, playbookId: string) =>
    apiRequest<{ id: string; status: string }>(`/remediation/playbooks/${playbookId}/publish`, token, {
      method: "POST",
    }),
  runSlaSweep: (token: string) =>
    apiRequest<{ evaluated_findings: number; new_escalations: Array<{ finding_id: string; level: string }> }>(
      "/remediation/sla-sweep",
      token,
      { method: "POST" },
    ),
  escalateFinding: (token: string, findingId: string, reason: string) =>
    apiRequest<{ id: string; status: string; escalated_to: string }>(
      `/remediation/findings/${findingId}/escalate`,
      token,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      },
    ),
  reassignLeaver: (token: string, departedUserId: string, fallbackUserId: string) =>
    apiRequest<{ reassigned_count: number; reassigned_plans: string[] }>(
      "/remediation/leaver-reassignment",
      token,
      {
        method: "POST",
        body: JSON.stringify({ departed_user_id: departedUserId, fallback_user_id: fallbackUserId }),
      },
    ),
  syncExternalTicket: (token: string, planId: string, provider: "jira" | "servicenow" | "slack") =>
    apiRequest<{ id: string; external_key: string }>(`/remediation/plans/${planId}/sync-ticket`, token, {
      method: "POST",
      body: JSON.stringify({ provider }),
    }),
  runAiInvestigation: (token: string, findingId: string, untrustedLogOverride?: string) =>
    apiRequest<AgentRunRecord>("/ai/investigations", token, {
      method: "POST",
      body: JSON.stringify({
        finding_id: findingId,
        untrusted_log_override: untrustedLogOverride ?? null,
      }),
    }),
  listFindingAiRuns: (token: string, findingId: string) =>
    apiRequest<AgentRunRecord[]>(`/ai/findings/${findingId}/runs`, token),
  submitAiFeedback: (
    token: string,
    findingId: string,
    agentRunId: string | null,
    verdict: "TRUE_POSITIVE" | "FALSE_POSITIVE" | "NEEDS_TUNING",
    recommendationAccepted: boolean,
    reason: string,
  ) =>
    apiRequest<{ id: string }>("/ai/feedback", token, {
      method: "POST",
      body: JSON.stringify({
        finding_id: findingId,
        agent_run_id: agentRunId,
        verdict,
        recommendation_accepted: recommendationAccepted,
        reason,
      }),
    }),
  getAiGovernance: (token: string) => apiRequest<AiGovernancePayload>("/ai/governance", token),
  getGovernanceOverview: (token: string) =>
    apiRequest<GovernanceOverviewPayload>("/governance/overview", token),
  decideException: (token: string, exceptionId: string, decision: "APPROVED" | "REJECTED") =>
    apiRequest<{ id: string; status: string }>(`/governance/exceptions/${exceptionId}/decide`, token, {
      method: "POST",
      body: JSON.stringify({ decision }),
    }),
  runExceptionExpirySweep: (token: string) =>
    apiRequest<{ expired_exceptions: string[]; reopened_findings: string[] }>(
      "/governance/exceptions/expiry-sweep",
      token,
      { method: "POST" },
    ),
  notifyRegulatorClock: (token: string, clockId: string) =>
    apiRequest<{ id: string; status: string }>(`/governance/breach-clocks/${clockId}/notify`, token, {
      method: "POST",
    }),
  exportEvidencePack: (token: string, framework = "ALL") =>
    apiRequest<CustodyManifestPayload>("/governance/evidence-pack", token, {
      method: "POST",
      body: JSON.stringify({ framework }),
    }),
  getTaxonomyEngine: (token: string, q = "") =>
    apiRequest<TaxonomyEnginePayload>(
      `/taxonomy/engine${q ? `?q=${encodeURIComponent(q)}` : ""}`,
      token,
    ),
  getOpsStatus: (token: string) => apiRequest<OpsStatusPayload>("/ops/status", token),
};
