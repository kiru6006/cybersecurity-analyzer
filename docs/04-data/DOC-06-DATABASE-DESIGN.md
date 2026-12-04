# DOC-06 Database & Data Design

Status: DRAFT · Owner: Sr Data Architect · Trace: `cyber-spec.md` §11, §19, `3.md` §4, ADR-002, ADR-005

## 1. Stores
| Store | Holds | Notes |
|---|---|---|
| PostgreSQL (system of record) | org, assets, findings, workflow, governance, audit | RLS on `tenant_id`; Alembic migrations |
| Graph (Postgres edges → Neo4j) | asset/identity/service/owner/finding relationships | access via `GraphRepository` interface |
| pgvector | RAG: ATT&CK, runbooks, SOPs, past incidents | per-tenant namespaces |
| Object store | raw evidence payloads, reports, exports | content-addressed (SHA-256), WORM bucket for audit |
| Timescale (opt.) | metric time series | KPI roll-ups |

## 2. Data domains (tables)
organisations, business_units, departments, teams, users · roles, permissions, user_roles · assets, applications, services, identities, asset_relationships · asset_owners, service_owners, responsibility_matrix · scanners, scan_jobs, scan_scopes, scan_results · findings, finding_occurrences, finding_categories, vulnerabilities · alerts, event_references, event_correlations · incidents, incident_timeline, incident_findings · indicators, threat_actors, techniques, campaigns · risk_scores, risk_factors · remediation_plans, action_items, dependencies, playbooks, playbook_versions · policies, controls, obligations, control_mappings · risk_acceptances, approvals · verification_jobs, closure_approvals · evidence_records, evidence_links, custody_events · agent_runs, agent_steps, agent_citations, eval_results, prompt_versions, model_registry · connectors, sync_jobs, sync_errors · notifications, sla_policies, escalations, audit_log.

## 3. Category-native finding (core columns)
```
finding(id, tenant_id, title, issue_type, primary_domain, threat_origin,
        detection_category, detection_method, business_impact, lifecycle_stage,
        risk_score, risk_confidence, first_seen, last_seen, fingerprint,
        ocsf_class_uid, source_connector, native_id)
finding_categories(finding_id, axis, value)   -- secondary domains, surfaces, ATT&CK, CWE
finding_raci(finding_id, role[R|A|C|I], principal_id, resolved_by, resolved_at)
evidence_links(finding_id, evidence_id, kind, hash)
```
Indexes: composite on (tenant_id, primary_domain, lifecycle_stage, risk_score desc); GIN on categories.

## 4. Graph model
Nodes: User, Identity, Team, Person, Application, Service, API, Repo, Commit, Asset, CloudResource, Database, Container, Vendor, Finding, Control, Technique, ThreatActor, Remediation.
Edges: OWNS, MEMBER_OF, RUNS_ON, DEPENDS_ON, CALLS, STORES, HAS_ACCESS_TO, DEPLOYED_FROM, AFFECTS, EXPLOITS, USES (actor→technique), MITIGATED_BY, VIOLATES, REMEDIATES. Every edge: `source, observed_at, confidence, evidence_id` (provenance).

## 5. Ownership resolution order
Explicit override → CMDB/service catalogue → cloud tags → CODEOWNERS → IdP group → last committer (low confidence) → Unowned queue. Freshness SLA: sync ≤ 24h; stale edges flagged.

## 6. Evidence chain of custody
Append-only `custody_events(evidence_id, action, actor, at, prev_hash, hash)`; hash chain verifiable; export packs signed.

## 7. Retention & privacy
Configurable per tenant; PII columns tagged (data catalogue) for redaction + DSR erasure; default raw evidence 1y, audit 7y (RBI-style, confirm).

## 8. RLS Policy & Partitioning Baseline
```sql
ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON findings
  USING (tenant_id = current_setting('app.tenant_id')::uuid);
```
`audit_log` and `finding_occurrences` partition monthly by `created_at` once row count > 10M. OCSF `class_uid` values: `2002` (Vulnerability), `2003` (Compliance), `2004` (Detection), `2005` (Incident).
