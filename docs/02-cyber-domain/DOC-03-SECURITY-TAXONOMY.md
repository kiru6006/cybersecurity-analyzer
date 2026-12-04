# DOC-03 Security Taxonomy (Category Framework)

Status: DRAFT · Owner: Sr Cybersecurity Expert · Trace: `3.md` (governing), `cyber-new.md` (L1–L5 Master Taxonomy), `cyber-spec.md` §3–6

## Rule
Every finding / asset / action carries **all 9 axes**. Taxonomies are **imported reference data** (versioned), not hardcoded.

| # | Axis | Values (source) | Cardinality |
|---|---|---|---|
| 1 | Security domain | 20 modules (below) | 1 primary + n secondary |
| 2 | Affected surface | 15 surfaces | multi |
| 3 | Threat origin | External, Internal, Third-party, Config failure, Software weakness, Control failure | 1 |
| 4 | Attacker objective | MITRE ATT&CK tactics/techniques (+ ATLAS for AI, D3FEND for countermeasures); state: confirmed / suspected path / theoretical | multi |
| 5 | Issue type | 10 types w/ own lifecycle (below) | 1 |
| 6 | Business impact | Critical / High / Medium / Low from asset criticality + data class | 1 |
| 7 | Ownership / RACI | Responsible, Accountable, Consulted, Informed | multi |
| 8 | Detection / scan category | 18 scan categories | 1 + method (agent, agentless, network, code, external, manual) |
| 9 | Lifecycle stage | New → Triaged → Assigned → In remediation → Pending verification → Closed / Accepted / Reopened | 1 |

Supplementary: CWE, CVE, OWASP Top 10:2025, OWASP API/LLM Top 10, CIS control, NIST CSF 2.0 function.

## 20 Security domains
Physical · Network · Endpoint · IAM · PAM · AppSec · API · Data · Cloud · Infrastructure · Container/K8s · DevSecOps · Supply chain · Vulnerability mgmt · SecOps · Threat intel · Human · AI/LLM · OT/IoT · GRC. (Default owner role per domain → DOC-04.)

## 15 Surfaces
User, Identity, Application, API, Endpoint, Network, Infrastructure, Cloud, Database, Container, Supply chain, Insider, AI, Physical, OT/IoT. Three-pillar roll-up for exec view: **User · App · Infra**.

## Issue types & closure conditions
| Type | Closure |
|---|---|
| Vulnerability | Verified rescan or approved exception |
| Misconfiguration | Config rescan + validation |
| Security alert | Confirmed FP or escalated to incident |
| Incident | Independent verification + post-incident review |
| Control gap | Control effectiveness test |
| Compliance violation | Audit evidence accepted |
| Threat intel | Indicator actioned or expired |
| Risk exception | Expiry review completed |
| Security debt | Closed or re-prioritised |
| Data breach | Regulatory obligations met + verified containment |

## Attack catalogues per pillar (from brd)
- **User:** phishing/quishing, BEC, credential stuffing, spraying, MFA fatigue, AiTM token theft, vishing, deepfake, insider exfil, shadow AI.
- **App:** OWASP Top 10:2025 A01–A10, prompt injection, tool/agent abuse, data poisoning, malicious dependencies.
- **Infra:** ransomware, lateral movement (Kerberoasting, PtH, DCSync), cloud misconfig, unpatched CVE (KEV+EPSS), CI/CD poisoning, DoS, container escape, shadow IT.

## Canonical Enum & Reference Schema
Taxonomies load from versioned YAML/JSON packs (`taxonomy_version`), keyed by slug:
- `SecurityDomain`: `physical`, `network`, `endpoint`, `iam`, `pam`, `appsec`, `api`, `data`, `cloud`, `infra`, `container_k8s`, `devsecops`, `supply_chain`, `vuln_mgmt`, `secops`, `threat_intel`, `human`, `ai_llm`, `ot_iot`, `grc`.
- `Surface`: `user`, `identity`, `application`, `api`, `endpoint`, `network`, `infrastructure`, `cloud`, `database`, `container`, `supply_chain`, `insider`, `ai`, `physical`, `ot_iot`.
- `ThreatOrigin`: `external`, `internal`, `third_party`, `config_failure`, `software_weakness`, `control_failure`.
- `IssueType`: `vulnerability`, `misconfiguration`, `security_alert`, `incident`, `control_gap`, `compliance_violation`, `threat_intel`, `risk_exception`, `security_debt`, `data_breach`.
- `LifecycleStage`: `new`, `triaged`, `assigned`, `in_remediation`, `pending_verification`, `closed`, `accepted`, `reopened`.

## Default Scanner → Axis Mapping (PoC)
| Source | OCSF Class | Default Domain | Surface | Origin | Issue Type | Scan Category |
|---|---|---|---|---|---|---|
| Wazuh | 2004 Detection Finding | `secops` / `endpoint` | `endpoint` | `external` / `internal` | `security_alert` | `endpoint_monitoring` |
| Trivy (SCA/Image) | 2002 Vulnerability Finding | `supply_chain` / `container_k8s` | `container`, `supply_chain` | `software_weakness` | `vulnerability` | `sca` / `container_scanning` |
| Prowler | 2003 Compliance Finding | `cloud` | `cloud` | `config_failure` | `misconfiguration` | `cspm` |

## 5-Level Hierarchical Master Taxonomy (`cyber-new.md` Consolidation)
Every finding and playbook maps into the 5-tier operational taxonomy (exposed via `GET /api/v1/taxonomy/hierarchy`):
- **L1 Main Category (20 modules):** Physical, Network/Zero-Trust, Endpoint, IAM, PAM, Application, API, Data/Crypto, Cloud, Infrastructure, Container/K8s, DevSecOps, Supply Chain, Vulnerability Mgmt, SecOps/IR, Threat Intel, Human, AI/Agentic, OT/IoT/Third-Party, GRC/Resilience.
- **L2 Subcategory (117 submodules):** e.g. Web Application Security, Cloud Storage Posture, Conditional Access & MFA, Container Image Integrity, LLM Guardrails & Residency.
- **L3 Capability / Control:** e.g. Input Validation, Public Access Block, Phishing-Resistant FIDO2 MFA, Pinned SBOM Lockfiles, Outbound PII Redaction Gateway.
- **L4 Security Issue (24 canonical operational patterns, visible + hidden risks):** e.g. SQL Injection, Public S3 Settlement Exposure, MFA Push-Bombing, Pre-Auth Edge RCE, Unredacted Shadow-AI Leakage.
- **L5 Tool or Compensating Control (35 registry entries):** e.g. Prowler, Trivy, Wazuh, Semgrep, ZAP, Garak, OPA, Keycloak.

Supports **many-to-many** category membership (`primary_domain` + `secondary_domains[]`) and all **18 Common Intelligence Capabilities** (including Dependency Intelligence and Prevention Intelligence).
