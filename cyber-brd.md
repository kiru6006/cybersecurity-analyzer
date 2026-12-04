


The platform you are describing is not a dashboard. It is a **cyber responsibility and intelligence graph** — a system whose primary output is not a chart, but a defensible answer to four questions for every finding: *What actually happened, why did it happen, who owns it, and what is the safest next action?*

The core architectural shift is moving from **alert-centric storage** (SIEM tables, log indexes) to an **entity-centric graph** where every user, application, infrastructure node, vulnerability, and code commit is a node, and ownership, exploitability, and remediation responsibility are edges. AI sits on top of that graph to reason across connections, not to summarize isolated alerts.

---

## 1. The Core Design Principle: The Ownership–Evidence Graph

Every serious AI security platform in 2026 converges on the same foundation: a **security graph enriched with ownership metadata at ingestion time**, not as an after-the-fact manual enrichment.

Wiz's Green Agent works because it already has “the full cloud environment through the Security Graph, code-to-cloud tracing, deep ownership context, and historical patterns of remediation.” The AI does not guess ownership; it traverses edges that were established when the asset was first discovered.

A practical open-source reference is the **Ephemeral GenAI SIEM** architecture, which explicitly embeds ownership into the graph from the start: “As soon as we identify an asset, we try to attach information like its classification, its business owner, and any known vulnerabilities. As soon as we identify a user account, we link it to the person or role and their department.” The result is that an alert arrives already framed as: *“Malware X on host Y, a finance server holding PII, owned by John Doe, could lead to GDPR impact.”*

This is the non-negotiable layer. Without it, every AI recommendation is a hallucination waiting to be assigned to the wrong team.

---

## 2. Layer-by-Layer Architecture

### Layer 1 — Entity Resolution & Graph Backbone

**Purpose:** Establish a single graph of *who* and *what* exists, before any alert is analyzed.

| Component | Role | Concrete reference |
|---|---|---|
| **Asset/identity graph** | Ingest users, apps, infra, cloud resources, repos into a property graph | **Cartography** (CNCF sandbox) extracts assets from 30+ providers into Neo4j and maps relationships like IAM chains and network paths |
| **Ownership resolution** | Attach business owner, technical owner, department, cost center to every node | Wiz-style “deep ownership context”; SafeCadence’s capability-based RBAC |
| **Evidence/provenance** | Every graph assertion carries a pointer to its source log line, scanner finding, or commit | “Full evidence and provenance chain” — each node carries an attribute pointing to the raw data that confirmed it |

**Why this matters for your app:** When a finding arrives, the graph already knows whether the affected node is a production finance server owned by `team-payments` or a developer laptop owned by `contractor-42`. Role-specific ownership is a graph traversal, not a lookup table.

---

### Layer 2 — Cross-Domain Classification & Attribution

**Purpose:** Categorize every issue by *attack type* and *surface* (user / application / infrastructure) using a shared taxonomy, and attribute it to a plausible source.

**Attack taxonomy:** Adopt **MITRE ATT&CK** as the canonical classification, because it already structures adversary behavior into tactics and techniques across the full lifecycle from reconnaissance to impact. Map every detection and scanner finding to an ATT&CK technique ID. This gives you a consistent language for “what kind of attack is this” that is independent of the scanner vendor.

**Surface classification:** Enforce a three-surface model at ingestion:

| Surface | Examples of sources | Attribution question |
|---|---|---|
| **User** | Identity providers (Okta, Entra), UEBA, phishing reports, endpoint logs | Which identity was involved? What role/department? Was MFA bypassed? |
| **Application** | SAST/DAST/SCA, code repos, API gateways, runtime app logs | Which service, repo, commit, or dependency introduced the exposure? |
| **Infrastructure / System** | CSPM, vulnerability scanners, network telemetry (Zeek, Suricata), EDR | Which asset, cloud resource, network path, or misconfiguration? |

**Attribution to source:** Do not stop at “a vulnerability exists.” Build an **adversary-exposure graph** that links threat actors, the techniques they use, the vulnerabilities those techniques exploit, and your specific environment. Tenable’s directed graph links 600+ threat groups to CVEs across 7,800 environments, shifting the question from “how severe is this CVE?” to “which named adversaries can reach my environment through this CVE?” For each finding, the platform should surface: *Which ATT&CK technique is this? Which threat groups are known to use it? Is this CVE in CISA KEV? What is the EPSS score?*

**Scanning-method awareness:** Record *how* the issue was discovered — agent-based EDR, agentless cloud scanner, network tap, code analysis, or external reconnaissance. The scan method affects confidence and remediation urgency. External Attack Surface Management (EASM) findings, for example, carry a different risk profile than internal CSPM misconfigurations because public exposure removes a layer of defense.

---

### Layer 3 — AI Reasoning Agents (The “Intelligence” Layer)

**Purpose:** Replace static correlation rules with **role-scoped AI agents** that investigate across the graph, produce evidence-backed root-cause hypotheses, and generate remediation plans that are safe for the specific owner.

The state of the art is **specialist agents, not one monolithic model**:

- **SOC Analyst Agent / Triage Agent:** Investigates an alert across logs, identity signals, and topology, and returns a case file with a verdict and the evidence behind it, instead of a raw alert.
- **Root Cause Agent:** When an issue surfaces, it traces the chain across code, configuration, identity, and infrastructure to answer *what introduced this* — a vulnerable dependency in a specific commit, an IAM policy change by a specific principal, or an exposed network path from an external IP.
- **Remediation Agent (Green-Agent pattern):** Generates a remediation plan that is **layer-appropriate and availability-aware**. If a fix could disrupt production, mark it “suggested” rather than mandatory, include restore instructions, and flag application-impact risks.

**How to make the AI trustworthy:** The agent’s output must be a **cited investigation**, not a black-box score. Every conclusion links to the graph path and the raw evidence that supports it. Sumo Logic’s DojoAI makes this explicit: “Every finding links to the query behind it, so the evidence is ready for your post-mortem.” The Ephemeral SIEM architecture goes further: because the pipeline saves intermediate artifacts, an auditor can drill from an incident report all the way down to the specific log-file line or EDR alert ID.

**AI-specific incident forensics:** If your platform also ingests AI/LLM application telemetry, add an **agent-forensics** module. Open-source projects like **AgentTrace** reconstruct kill-chain narratives for AI-agent incidents from OpenTelemetry GenAI spans, MCP server logs, and OAuth records, with chain-of-custody and MITRE ATLAS alignment.

---

### Layer 4 — Responsibility Mapping & Role-Specific Command Center

**Purpose:** Turn the graph + AI reasoning into **role-specific ownership assignments** and a command center that shows each stakeholder only what they are accountable for.

This is where most dashboards fail: they show the same charts to the SOC analyst, the cloud platform team, and the application owner. Your platform should instead render **views scoped by graph-derived ownership**:

| Role | What they see | How ownership is derived |
|---|---|---|
| **SOC Analyst** | Investigations needing human judgment, with evidence chains and confidence scores | Triage queue with ATT&CK context and ownership links |
| **Application Owner** | Findings traced to their repos, dependencies, and deployed services, with code-level remediation | Code-to-cloud tracing from graph edges |
| **Infrastructure / Cloud Platform** | Attack paths that cross their assets, misconfigurations, and network exposure | Attack-path graph membership and public-exposure flags |
| **Identity / IAM Team** | Non-human identity lifecycle issues, privilege-escalation paths, over-permissioned roles | Identity graph with effective-permission edges |
| **Executive / Risk Owner** | “Weak link” assets whose fix collapses the most attack paths, and business-impact framing | SafeCadence’s “Weak Link” card: “Fix `edge-fw-01` and 7 attack paths collapse — fleet score climbs 64 → 78” |

**The command-center output should be a decision, not a metric.** For every high-priority issue, the platform should present: *Problem → Evidence → Root cause → Suggested fix → Owner → Impact of fix → Confidence.* This is the “problem–solution–responsibility” chain you described, rendered as a navigable graph path rather than a ticket.

---

### Layer 5 — Action & Orchestration (Closing the Loop)

**Purpose:** Move from insight to remediation without forcing humans to copy findings into tickets.

Integrate with SOAR and ticketing through API/webhook orchestration. A proven open-source pattern is:

> **Wazuh (detection) → Shuffle or n8n (SOAR orchestration) → LLM agent (triage/reasoning) → TheHive (case management) → Cortex/MISP (enrichment) → notification**

The AI layer should not auto-execute destructive fixes. Follow the governed-agent model: the agent proposes, the owner approves, and the action is executed with a rollback plan. SafeCadence’s approach — “Nothing is ever auto-executed without explicit approval” and per-vendor rollback plans — is the correct safety posture for a responsibility-centric platform.

---

## 3. Concrete Open-Source Stack Recommendation

| Layer | Recommended components | Why |
|---|---|---|
| **Graph backbone** | **Cartography** + **Neo4j** | Mature CNCF project; maps assets, identities, IAM chains, and network paths into a queryable graph |
| **Detection / telemetry** | **Wazuh** (endpoint/cloud), **Zeek/Suricata** (network), **Trivy/Grype** (container/SCA) | Broad coverage; Wazuh is the de facto open-source SIEM/EDR in AI-SOC prototypes |
| **Case management / SOAR** | **TheHive** + **Shuffle** or **n8n** | Proven open-source incident-response stack with API-driven orchestration |
| **Threat intelligence / prioritization** | **MITRE ATT&CK**, **CISA KEV**, **EPSS**, **MISP** | Standard taxonomies for attack type and exploitation likelihood |
| **AI agent framework** | **LangGraph** or a lightweight agent loop with a local/API LLM | Community projects already use LangGraph with Wazuh/TheHive/MISP for multi-tenant SOC automation |
| **Ownership / RBAC reference** | **SafeCadence** (architecture reference) | Capability-based RBAC, attack-path graph, AI policy intelligence, local-first design |
| **AI-agent forensics (optional)** | **AgentTrace** | Chain-of-custody and kill-chain reconstruction for LLM/agent incidents |
| **Evidence/provenance pattern** | Ephemeral GenAI SIEM architecture | Shows how to embed provenance and ownership into graph nodes from ingestion |

---

## 4. Build Sequence (What to Build First, and What to Avoid)

**Phase 1 — Graph before AI.** Build the entity graph with ownership resolution and evidence pointers. Ingest at least one identity source (Okta/Entra), one cloud provider, one code repository, and one scanner. Without this, AI reasoning has nothing grounded to reason over.

**Phase 2 — Classification and attribution.** Map all findings to ATT&CK techniques and to user/app/infra surfaces. Add KEV/EPSS enrichment. Build the adversary-exposure view: for each finding, show which threat actors are known to use the technique and whether the CVE is actively exploited.

**Phase 3 — One reasoning agent, deeply scoped.** Start with a **Root Cause Agent for a single high-value domain** (e.g., cloud infrastructure or application dependencies). Do not build a general-purpose “security chatbot.” Scope it to traverse the graph and return cited evidence. Measure whether its ownership assignments match ground truth.

**Phase 4 — Role views and action loop.** Once the agent’s ownership and root-cause outputs are reliable, expose role-scoped views and connect the highest-confidence recommendations to TheHive/Shuffle for human-approved remediation.

**What to avoid:** Do not build a “dashboard with an LLM sidebar.” Do not let the AI assign ownership from natural-language guessing; ownership must come from the graph. Do not auto-remediate without an approval gate and rollback path. And do not treat non-CVE exposures (misconfigurations, weak credentials, end-of-life software) as second-class — Tenable’s data shows non-CVE exposures are present in virtually 100% of organizations and may confer more breach risk than CVE-linked findings.

The platform you are describing is ultimately a **responsibility engine disguised as a security tool**. Its moat is not the AI model; it is the quality and completeness of the ownership-and-evidence graph beneath it. Build that graph first, keep every AI conclusion traceable to a graph path, and the role-specific command center becomes a natural projection of the truth rather than a static set of panels.


Building a true **AI Cybersecurity Intelligence & Command Center** means moving away from passive pie charts and toward an **operational decision engine**: one that ingests telemetry, traces the root cause, maps the blast radius, assigns a specific owner, and proposes a reversible fix for human approval.

---

## 1. Command Center Roles & Ownership Matrix

A functional command center routes every finding to the exact person who can fix it, rather than dumping everything into a single SOC queue.

| Role | Primary Domain | What They Need from the Platform | Actionable Ownership |
| --- | --- | --- | --- |
| **SOC Analyst (L1/L2)** | Real-time alerts, SIEM/EDR triage | Deduplicated alerts, entity risk scores, MITRE ATT&CK mapping, auto-collected evidence | Validate true positives, trigger containment (isolate host, revoke session) |
| **Incident Responder (IR / L3)** | Active breaches, forensics | Attack graph (identity → asset → IP), timeline reconstruction, blast radius | Eradication, forensic capture, post-mortem, legal/regulatory reporting |
| **AppSec / Product Engineer** | Code, APIs, dependencies | Exact file/line number, reachable CVE proof, auto-generated PR patch | Fix code vulnerabilities, rotate leaked secrets, patch libraries |
| **Cloud / DevSecOps Engineer** | IaC, K8s, IAM, VPCs | Misconfigured Terraform/YAML block, over-privileged IAM role path | Apply IaC fixes, tighten security groups, enforce least privilege |
| **IT / IAM Administrator** | Endpoints, AD/Entra ID, SaaS | Compromised user context, impossible travel, shadow IT apps | Reset credentials, enforce MFA, patch OS, quarantine endpoints |
| **GRC / Compliance & Legal** | Audit, DPDP/GDPR/RBI/ISO 27001 | Control drift, audit ledger of AI/human decisions, breach clock | Regulatory notifications, policy exceptions, risk sign-off |
| **CISO / Security Leadership** | Risk posture & ROI | Mean Time to Respond (MTTR), top systemic bottlenecks, unowned assets | Budget allocation, SLA enforcement, board reporting |

---

## 2. Category-Wise Breakdown: Attacks, Origins, Scanning & Fixes

Your platform should classify every incoming signal into three core pillars so routing and remediation playbooks stay deterministic.

### A. User-Based (Identity & Human Layer)

* **Where it comes from:** Compromised credentials, phishing emails, MFA fatigue, deepfake voice/video impersonation, rogue insiders, or unmanaged personal devices.
* **Attack types:** Credential stuffing, Business Email Compromise (BEC), session hijacking, token theft, privilege escalation via social engineering, data exfiltration.
* **How it is scanned/detected:**
* **UEBA (User & Entity Behavior Analytics):** Detects anomalous login times, impossible travel, or unusual data downloads.
* **IdP & Email Telemetry:** Okta/Entra ID logs, DMARC/DKIM/SPF failures, URL detonation sandboxes.
* **DLP (Data Loss Prevention):** Flags bulk downloads or sensitive file uploads to personal drives.


* **Owner & Solution:** **SOC + IT/IAM Admin** → Revoke active OAuth/SSO tokens, force password reset, require phishing-resistant MFA (FIDO2), quarantine email across all mailboxes.

### B. App-Based (Code, API & Software Supply Chain)

* **Where it comes from:** Insecure developer code, outdated open-source packages, misconfigured API gateways, hardcoded secrets in Git, or poisoned CI/CD pipelines.
* **Attack types:** OWASP Top 10 risks — Broken Access Control (IDOR), Injection (SQLi, Command, Prompt Injection), Cross-Site Scripting (XSS), Cryptographic Failures, SSRF, API abuse, and malicious third-party dependencies.
* **How it is scanned/detected:**
* **SAST (Static Analysis):** Scans source code in repos/PRs (e.g., Semgrep, CodeQL).
* **DAST (Dynamic Analysis):** Probes running apps/APIs like an attacker (e.g., OWASP ZAP, Nuclei).
* **SCA (Software Composition Analysis):** Checks SBOMs against CVE databases and CISA KEV (e.g., Trivy, Snyk).
* **Secrets Scanning:** Catches API keys/tokens in commits (e.g., Gitleaks, TruffleHog).
* **WAF / RASP:** Blocks live exploit payloads at runtime.


* **Owner & Solution:** **AppSec + Feature Developer** → Block vulnerable PR in CI/CD, generate patch diff, rotate exposed secrets immediately, deploy temporary WAF virtual patch while code fix ships.

### C. System & Infra-Based (Cloud, Network, OS & Containers)

* **Where it comes from:** Unpatched servers, exposed S3 buckets/databases, open firewall ports, overly permissive IAM roles, unhardened container images, or lateral movement inside the VPC.
* **Attack types:** Ransomware, Remote Code Execution (RCE) on unpatched services, cryptojacking, container escape, DDoS, DNS tunneling, Man-in-the-Middle (MitM), and living-off-the-land (LotL) binaries.
* **How it is scanned/detected:**
* **CSPM / IaC Scanning:** Audits AWS/Azure/GCP configs and Terraform files (e.g., Prowler, Checkov).
* **EDR / XDR & Host Agents:** Monitors process trees, file integrity, and kernel calls (e.g., Wazuh, Falco, CrowdStrike).
* **Network / NDR & Vulnerability Scanners:** Scans open ports, TLS ciphers, and East-West traffic (e.g., OpenVAS, Zeek, Suricata).


* **Owner & Solution:** **Cloud/DevSecOps + Infra/SOC** → Isolate compromised host/pod, block C2 IP at firewall, apply OS/kernel patch, submit Terraform PR to close public access.

---

## 3. Turning Alerts into an AI Command Center (Not a Dashboard)

To bridge fragmented tools instead of just displaying their data, design the platform around a **5-stage closed loop**:

1. **Universal Normalization:** Ingest logs from EDR, cloud, SAST, and IdP into a single schema (such as **OCSF — Open Cybersecurity Schema Framework**) so every tool speaks the same language.
2. **Attack Graph & Context Correlation:** Link `User → Session → Endpoint → App/API → Cloud Asset` in a graph database (e.g., Neo4j). A low-severity CVE on an internal test box is noise; the same CVE on an internet-facing server with an admin IAM role is a P0 incident.
3. **Multi-Agent AI Triage:** Use specialized agents rather than one giant prompt:
* *Threat Intel Agent:* Enriches IPs, hashes, and CVEs against live feeds (CISA KEV, NVD, MITRE ATT&CK).
* *Investigation Agent:* Queries logs and the attack graph to trace where the issue started and what else it touched.
* *Remediation Agent:* Drafts the exact fix (Terraform diff, firewall rule, or IAM revocation) tailored to the asset owner.


4. **Role-Based Ownership Routing:** Auto-resolve ownership via Git `CODEOWNERS`, cloud resource tags, or CMDB, and push the ticket directly to the right person's view (Jira/Slack/Command Center inbox) with SLA timers.
5. **Human-in-the-Loop Approval & Replayable Audit Ledger:** Never let AI execute destructive containment blindly. Suspend playbooks at **approval gates** so a human clicks *Approve* before an account is disabled or a host is isolated, and log every AI reasoning step in an immutable ledger for compliance.

---

## 4. Open-Source & GitHub Patterns to Study

Several active open-source projects demonstrate these exact patterns and can serve as architectural references or building blocks:

* **`beenuar/AiSOC` (GitHub):** A strong blueprint for a self-hostable AI SOC. It combines alert fusion, LLM-agent triage, MITRE ATT&CK mapping, a Neo4j attack graph, CISA KEV threat intel, human approval gates, and a **replayable decision ledger** for every agent step.
* **`NareenAsad/cyberguard-platform` & `nirajguptaa/AI-Powered-Cybersecurity-Threat-Intelligence-System` (GitHub):** Good references for **multi-agent orchestration** (splitting Threat Intel Collector, Vulnerability Researcher, Incident Response Advisor, and Report Generator using CrewAI / LangGraph).
* **Open-Source Detection Stack to Integrate:**
* **SIEM / EDR:** Wazuh
* **Cloud Posture:** Prowler / Trivy
* **AppSec / Code:** Semgrep / OWASP ZAP
* **Threat Intel:** OpenCTI / MISP



---

## 5. Practical Architecture & Tech Stack to Build It

If you want to build a working, high-impact v1 (or a local-first/static-friendly PoC that scales to enterprise):

* **Frontend (Command Center UI):** React + TypeScript + Tailwind CSS. Build **role-switched workspaces** (SOC Queue, AppSec Fix View, Cloud Drift View, Attack Graph Explorer) instead of generic KPI cards.
* **Backend & Orchestration:** Python (FastAPI) + **LangGraph** (preferred over linear chains because it natively supports stateful loops and human-in-the-loop approval interrupts).
* **Data & Graph Layer:**
* **PostgreSQL + `pgvector`:** Stores normalized OCSF events, playbooks, RAG knowledge base (NIST CSF, MITRE ATT&CK, internal SOPs), and the audit ledger.
* **Neo4j (or lightweight in-memory graph for PoC):** Maps blast radius and ownership paths.


* **Connector / MCP Layer:** Expose scanners and ticketing systems (GitHub, Jira, AWS, Wazuh) via **Model Context Protocol (MCP)** tools so AI agents can query live evidence and propose actions safely.

**Recommended Build Sequence:**

1. **Phase 1 (Core Schema & Ingestion):** Define a unified finding schema (Category: User/App/Infra, Source Scanner, Asset, Owner, Severity, Raw Evidence) and build 3 mock/real connectors (e.g., Trivy for App, Prowler for Infra, IdP logs for User).
2. **Phase 2 (Multi-Agent Triage + Graph):** Wire up LangGraph agents to enrich findings with MITRE ATT&CK / CISA KEV, link related entities, and output a structured `Problem → Root Cause → Blast Radius → Recommended Fix → Assigned Owner` object.
3. **Phase 3 (Role-Based Command UI & Approval Gates):** Build the 3-pane command center (Queue | Investigation & Attack Graph | Action & Approval Drawer) with a full audit trail of every AI and human decision.



# AI Cyber Intelligence Command Center: Blueprint

**Core idea:** Not a dashboard. A decision engine: **Signal → Root cause → Fix → Owner → Verify**. Every alert must end in a named owner and an action.

---

## 1. Who is involved (role map)

| Role | Owns | Needs from platform |
|---|---|---|
| CISO / exec | Risk posture, budget | Risk score trend, top business-impact exposures |
| SOC analyst L1/L2/L3 | Triage, investigation, containment | Prioritized queue, enriched alert, playbook |
| Detection engineer | Rules, correlation, false positive tuning | Rule hit rates, FP stats, ATT&CK coverage gaps |
| Threat intel analyst | IOCs, actor profiles | Campaign clusters, IOC feeds |
| AppSec / DevSecOps | SAST/DAST/SCA findings, pipeline gates | Per-repo findings, CWE/OWASP mapping, fix PRs |
| Cloud / infra / SRE | Misconfig, patching, network | Asset-level exposure, CSPM drift |
| IAM team | Identity, MFA, privileged access | Account risk, dormant/over-privileged accounts |
| Endpoint / IT | EDR, patch rollout | Host risk, missing patches |
| App / product owner | Business-app risk acceptance | Risk acceptance workflow, SLA breach |
| Legal / DPO / compliance | Breach notification, DPDP/GDPR | Incident clock, data-impact classification |
| Vendor / 3rd-party mgr | Supply-chain risk | Vendor exposure, SBOM gaps |
| End user | Phishing reporting, awareness | Simple report button, feedback loop |

**Key insight:** The hardest part is ownership mapping, not detection. Each asset, repo, identity, and vendor needs an owner in a graph (CMDB/service catalog + Git CODEOWNERS + IdP groups).

---

## 2. Where issues come from (source taxonomy)

| Layer | Source | Example tools (open source / commercial) |
|---|---|---|
| Code | SAST, secrets, IaC scan | Semgrep, Bandit, Gitleaks, Checkov |
| Dependencies | SCA, SBOM | Syft, Grype, OSV-Scanner, Dependency-Track |
| Web/API runtime | DAST | OWASP ZAP, Nuclei |
| Endpoint | EDR, osquery | Wazuh agent, Velociraptor, osquery |
| Network | IDS/NDR | Suricata, Zeek, Security Onion |
| Cloud | CSPM/CIEM | Prowler, ScoutSuite, CloudSploit |
| Identity | IdP logs, UEBA | Entra/Okta logs, Keycloak events |
| Email/user | Phishing reports | Gmail/M365 connectors, user report button |
| Threat intel | IOCs, CVE feeds | MISP, OpenCTI, NVD, CISA KEV, EPSS, OTX |

**Scanning flow:** scanner runs → findings normalized (OCSF or ECS schema) → dedup → enrichment (KEV, EPSS, asset criticality, owner) → risk score → routed to owner.

---

## 3. Attack taxonomy (category-wise)

### A. User-based (human layer)
- Phishing / spear-phishing / quishing (QR)
- Business email compromise (BEC) and invoice fraud
- Credential stuffing, password spraying, MFA fatigue / push bombing
- Session token theft (AiTM proxies, e.g. Evilginx-style)
- Social engineering: vishing, help-desk impersonation
- Deepfake voice/video fraud
- Insider threat: data exfiltration, privilege misuse
- Shadow AI / data leakage into LLM tools

### B. Application-based (OWASP Top 10:2025, web/API/AI)
Per the OWASP Top 10:2025 release:
- **A01 Broken Access Control** (now includes SSRF): top risk
- **A02 Security Misconfiguration**
- **A03 Software Supply Chain Failures** (new)
- **A04 Cryptographic Failures**
- **A05 Injection**
- **A06 Insecure Design**
- **A07 Authentication Failures**
- **A08 Software or Data Integrity Failures**
- **A09 Logging & Alerting Failures**
- **A10 Mishandling of Exceptional Conditions** (new)

**AI-app extras** (LLM/agent systems, flagged in press coverage of OWASP's list): prompt injection (direct and indirect), tool/agent abuse, data poisoning, model/output exfiltration, excessive agency. [Likely]. Verify against OWASP LLM Top 10 directly before citing.

### C. System / infrastructure-based
- Ransomware and double extortion
- Lateral movement, Kerberoasting, Pass-the-Hash, DCSync (AD)
- Cloud misconfig: public buckets, over-permissive IAM roles, exposed metadata endpoints
- Unpatched CVEs (prioritize by KEV + EPSS, not CVSS alone)
- Supply-chain compromise: malicious packages, CI/CD poisoning, build-pipeline tampering
- Denial of service (volumetric, L7, DNS amplification)
- Privilege escalation and persistence
- Container/Kubernetes escape, exposed API servers
- Rogue or unmanaged assets (shadow IT)

### Mapping layer
Tag every event to **MITRE ATT&CK** technique IDs. This gives coverage heatmaps and detection-gap analysis for the detection engineer.

---

## 4. Platform modules (problem → solution → owner)

Each module answers five questions: **what happened, where it came from, why it matters, what to do, who owns it.**

1. **Command center (home):** risk score by business unit, active incidents, SLA breaches, top 5 exposures with owner
2. **Attack origin tracer:** entry point → lateral path → impact graph (kill chain view)
3. **Exposure register:** CVE/misconfig/vuln per asset, KEV/EPSS priority, owner, SLA, risk acceptance
4. **Ownership graph:** asset/repo/identity/vendor → team → person → escalation path
5. **Playbook engine:** AI-suggested runbook per alert type, with approval gates
6. **Role views:** CISO (trend, budget), analyst (queue), engineer (fix PR), IAM (account risk)
7. **Compliance/governance:** DPDP, ISO 27001, SOC 2 controls mapped to findings and evidence
8. **Audit trail:** every AI recommendation, human action, and automated response logged

---

## 5. Architecture (practical)

```
Sources → Collectors (agents/APIs/webhooks)
   → Ingest bus (Kafka/Redpanda or NATS)
   → Normalizer (OCSF) → Dedup/Correlation (rules + Sigma)
   → Enrichment (KEV, EPSS, OTX, MISP/OpenCTI, CMDB owner lookup)
   → Risk scorer (asset criticality × exploitability × exposure)
   → AI triage service (RAG over ATT&CK, runbooks, past incidents)
   → Ownership resolver (graph DB)
   → Action layer (ticket, Slack, SOAR playbook, human approval gate)
   → Store: OpenSearch (events), Postgres (cases/owners), object store (evidence)
   → API: FastAPI  → UI: Angular standalone + ag-grid / ag-charts
```

**Stack recommendation**
- Backend: Python 3.12, FastAPI, Pydantic, SQLAlchemy, Celery or Temporal for workflows
- Data: OpenSearch, PostgreSQL + TimescaleDB, Neo4j (ownership graph), Redis
- Streaming: Redpanda/Kafka
- AI: Claude/GPT for triage and summaries; local model (Llama/Qwen via vLLM) for sensitive logs; pgvector or Qdrant for RAG
- Frontend: Angular standalone components, ag-grid (queues), ag-charts (trends), SSE/WebSocket for live alerts
- Infra: Kubernetes (Helm), Terraform, OpenTelemetry, Prometheus/Grafana
- Open-source building blocks to study or integrate: **Wazuh** (SIEM/XDR), **OpenCTI** (threat intel), **MISP**, **TheHive** or **DFIR-IRIS** (case mgmt), **Cortex** (observables), **Shuffle** (SOAR), **Suricata + Zeek / Security Onion** (network), **Velociraptor** (DFIR)
- Reference labs seen on GitHub: APTL (Wazuh + Suricata + MISP + TheHive + Cortex + Shuffle, with MCP servers for AI agents); Medusa (bash orchestrator for 35 security tools). Verify license and maintenance status before adopting.

---

## 6. AI intelligence layer (what makes it not-a-dashboard)

- **Correlation:** cluster alerts into one incident (same actor, host, or IOC)
- **Narrative:** plain-language "what happened, why, what next" per role
- **Root-cause:** trace to the misconfig, code commit, or user action that enabled it
- **Remediation:** generate a fix PR, Terraform diff, or IAM policy change (human-approved)
- **Prioritization:** risk = business impact × exploitability (KEV/EPSS) × exposure × owner SLA
- **Forecasting:** trend anomalies, expected attack volume per sector

**Guardrails (non-negotiable)**
- LLM never executes containment without human approval for high-severity actions
- Logs are untrusted input: defend against indirect prompt injection (strip, sandbox tool calls, allowlist actions)
- Show evidence with every AI claim; no unsourced conclusions
- Tenant isolation, PII redaction before LLM calls, DPDP-compliant retention
- Log every model call for audit (prompt, output, model version)

---

## 7. Phased build plan

| Phase | Weeks | Scope | Exit criteria |
|---|---|---|---|
| 0. Scope | 1 | Pick 1 vertical (e.g., SMB web + endpoint), define role views | Signed-off role matrix |
| 1. Ingest | 2–4 | Wazuh/Suricata/Gmail/GitHub connectors → OCSF | Events normalized, 3 sources live |
| 2. Enrich & score | 5–6 | KEV/EPSS, owner mapping, risk score | Top-10 exposure list with owners |
| 3. Command center | 7–9 | Role dashboards, incident view, ag-grid queue | Analyst can triage end-to-end |
| 4. AI triage | 10–12 | RAG triage, narratives, playbook suggestions | Measured accuracy vs analyst labels |
| 5. Actions | 13–14 | Ticketing, Slack, approval-gated SOAR | Closed-loop: alert → ticket → verified fix |
| 6. Harden | 15+ | Multi-tenant, RBAC, audit, load test | Pen test, SLO met |

---

## 8. Risks and tradeoffs

| Risk | Impact | Mitigation |
|---|---|---|
| Alert fatigue | Analysts ignore platform | Correlate to incidents, measure FP rate |
| Stale ownership data | Wrong owner gets paged | Sync from IdP + CODEOWNERS + CMDB, SLA on freshness |
| LLM hallucinated root cause | Wrong fix | Evidence-linked outputs, confidence tags, human approval |
| Prompt injection via logs | Agent takes unsafe action | Treat logs as data, tool allowlist, no auto-exec |
| Data residency/PII to LLM | DPDP breach | Redact, self-host model option for sensitive tenants |
| Scale (events/sec) | Cost, latency | Tiered storage, sampling for low-value logs, Sigma first |
| Scope creep | Never ships | Lock one vertical for MVP |

---

## 9. Confidence

- OWASP Top 10:2025 list and new categories: **[Certain]** (multiple sources agree)
- Open-source tool roles (Wazuh, OpenCTI, TheHive, Shuffle, Suricata, Zeek, Velociraptor): **[Certain]**
- Attack taxonomy and architecture pattern: **[Likely]** (industry standard, not sourced from a single authority)
- Specific GitHub repo maturity/license: **[Guessing]** until verified on the repo page
- Phase timelines: **[Guessing]**, depends on team size

---

## 10. Build prompt (paste into Claude Code / Antigravity)

```
Build an MVP AI cyber-intelligence command center. Not a dashboard.
Output: problem → root cause → fix → owner → verify, per incident.

Stack: FastAPI (Python 3.12), PostgreSQL, OpenSearch, Redpanda, Angular 18+ standalone components, ag-grid, ag-charts.
Structure:
  backend/app/{ingest,normalize,enrich,score,ownership,ai_triage,actions,api}
  frontend/src/app/{command-center,incidents,exposures,ownership,playbooks}

Phase 1 scope:
1. Ingest Wazuh alerts via webhook → normalize to OCSF
2. Enrich with CISA KEV + EPSS; tag MITRE ATT&CK IDs
3. Score: impact × exploitability × exposure
4. Resolve owner from ownership table (asset → team → person)
5. REST: /incidents, /exposures, /owners/{id}/queue
6. Angular command center: top risks, owner, SLA, role filter

Constraints: no auto-remediation; redact PII before any LLM call;
treat log content as untrusted; log all model calls; add tests for scorer and owner resolver.
Output: changed files, run commands, test results, open risks.
```


