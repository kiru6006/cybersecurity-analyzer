**CyberSentinel AI**  
**Enterprise Cybersecurity Intelligence, Accountability & Remediation Platform**  
**Final Category-Centric Product Requirements Document (PRD)**

This version is deliberately structured so that **every major dimension of cybersecurity data is explicitly surfaced by category**. The platform must make cyber data visible, navigable, and actionable across all classification axes simultaneously.

---

### 1. Product Core Principle (Category-First)

CyberSentinel AI is a **category-driven operational intelligence system**. Every finding, asset, risk, and action must be classifiable and displayable across multiple orthogonal categories at the same time. The UI and data model must allow users to slice the same underlying data by any combination of:

- Security Domain
- Affected Entity / Surface
- Threat Origin
- Attacker Objective (MITRE ATT&CK)
- Issue Type
- Business Impact Level
- Ownership / RACI Role
- Detection Source / Scan Category
- Lifecycle Stage

The system never shows a finding in isolation. It always shows the finding **in context of all applicable categories**.

---

### 2. Master Category Framework

#### 2.1 Security Domain Categories (20 Product Modules)

| # | Security Domain | Primary Data Shown | Primary Owner Category |
|---|-----------------|--------------------|------------------------|
| 1 | Physical Security | Facility access, hardware tampering, data centre events | Physical Security Manager |
| 2 | Network Security | Traffic anomalies, firewall rules, DNS, VPN, DDoS | Network Security Engineer |
| 3 | Endpoint Security | Malware, ransomware, unauthorised software, device posture | Endpoint Security Lead |
| 4 | Identity & Access Management | Authentication events, account takeover, MFA status | IAM Lead |
| 5 | Privileged Access Management | Admin accounts, service accounts, elevation events | PAM Lead |
| 6 | Application Security | Code vulns, XSS, injection, broken access control | AppSec Lead |
| 7 | API Security | Broken object authorisation, token abuse, excessive data exposure | API Security Engineer |
| 8 | Data Security | Sensitive data exposure, unauthorised queries, classification | Data Security Lead |
| 9 | Cloud Security | Public storage, excessive permissions, cloud misconfigs | Cloud Security Lead |
| 10 | Infrastructure Security | Unpatched servers, exposed services, OS configuration | Infrastructure Lead |
| 11 | Container & Kubernetes Security | Vulnerable images, insecure workloads, privileges | Platform Engineering Lead |
| 12 | DevSecOps | CI/CD pipeline issues, repository security, build security | DevSecOps Lead |
| 13 | Software Supply Chain Security | Compromised dependencies, malicious packages, SBOM gaps | Product Security Lead |
| 14 | Vulnerability Management | CVEs, patches, KEV/EPSS prioritisation | VM Lead |
| 15 | Security Operations | Alerts, incidents, investigations, hunting | SOC Manager |
| 16 | Threat Intelligence | Threat actors, campaigns, indicators, techniques | CTI Lead |
| 17 | Human Security | Phishing, awareness failures, insider risk | Security Awareness Lead |
| 18 | AI & LLM Security | Prompt injection, model abuse, agent misuse, data leakage | AI Security Lead |
| 19 | OT & IoT Security | Industrial systems, connected devices, operational disruption | OT Security Lead |
| 20 | Governance, Risk & Compliance | Control gaps, policy violations, regulatory obligations | GRC Lead |

Every domain view must show: open findings, critical exposures, ownership coverage, scan coverage, SLA compliance, and verified closure rate for that domain.

#### 2.2 Affected Entity / Surface Categories

| Category | Cyber Data Focus | Typical Sources |
|----------|------------------|-----------------|
| User-based | Phishing, credential theft, social engineering, behavioural anomalies | IdP logs, UEBA, email security, DLP |
| Identity-based | Account takeover, privilege escalation, token abuse, dormant accounts | IAM, PAM, identity providers |
| Application-based | Injection, XSS, broken access control, insecure design | SAST, DAST, code repos |
| API-based | Broken object-level authorisation, excessive data exposure, token misuse | API gateways, DAST, runtime |
| Endpoint-based | Malware, ransomware, unauthorised software, device compromise | EDR, endpoint agents |
| Network-based | DDoS, malicious traffic, DNS abuse, interception | NDR, Zeek, Suricata, firewalls |
| Infrastructure-based | Unpatched systems, exposed services, configuration weaknesses | Vulnerability scanners, configuration assessment |
| Cloud-based | Public storage, excessive IAM, misconfigured resources | CSPM, cloud APIs |
| Database-based | Unauthorised access, data theft, insecure configurations | Database activity monitoring, CSPM |
| Container-based | Vulnerable images, insecure workloads, privilege issues | Container scanners, Kubernetes security |
| Supply-chain-based | Compromised packages, malicious dependencies, vendor breaches | SCA, SBOM tools |
| Insider-based | Privilege misuse, data exfiltration, policy violations | UEBA, DLP, identity |
| AI-based | Prompt injection, model manipulation, agent misuse, data leakage | AI security scanners, LLM telemetry |
| Physical-based | Device theft, unauthorised facility access, hardware tampering | Physical access systems |
| OT/IoT-based | Insecure devices, compromised controllers, operational impact | OT security tools |

#### 2.3 Threat Origin Categories

| Origin | Description | Data Emphasis |
|--------|-------------|---------------|
| External | Internet-originated actors and campaigns | Threat actors, IOCs, external attack surface |
| Internal | Employees, contractors, compromised internal accounts | Insider risk, behavioural analytics |
| Third-party | Vendors, suppliers, trusted integrations | Vendor risk, supply-chain findings |
| Configuration failure | Insecure settings or accidental exposure | Misconfiguration findings, CSPM/IaC |
| Software weakness | Design defects, vulnerable code or dependencies | CWE, CVE, SCA, SAST |
| Control failure | Missing, disabled, or ineffective controls | Control gaps, compliance violations |

#### 2.4 Issue Type Categories

| Issue Type | Lifecycle Focus | Closure Condition |
|------------|-----------------|-------------------|
| Vulnerability | Patch / mitigate / accept | Verified rescan or approved exception |
| Misconfiguration | Correct configuration | Configuration rescan + validation |
| Security Alert | Triage → investigate | Confirmed false positive or escalated to incident |
| Incident | Contain → eradicate → recover | Independent verification + post-incident review |
| Control Gap | Implement or compensate control | Control effectiveness test |
| Compliance Violation | Remediate + evidence | Audit evidence accepted |
| Threat Intelligence | Enrich + hunt | Indicator actioned or expired |
| Risk Exception | Time-bound acceptance | Expiry review completed |
| Security Debt | Planned remediation | Debt item closed or re-prioritised |
| Data Breach | Contain + notify + investigate | Regulatory obligations met + verified containment |

#### 2.5 Detection / Scan Categories

| Scan Category | Data Shown | Example Tools |
|---------------|------------|---------------|
| Network scanning | Hosts, ports, services | Nmap |
| Infrastructure scanning | Servers, patches, CVEs | Qualys, Nessus, Greenbone |
| SAST | Source code weaknesses | Semgrep, SonarQube |
| DAST | Running application behaviour | ZAP |
| SCA | Third-party dependencies | Trivy, Snyk |
| Secret scanning | Exposed credentials | Gitleaks |
| Container scanning | Images and packages | Trivy, Grype |
| CSPM | Cloud resource configurations | Prowler |
| IaC scanning | Terraform / deployment templates | Checkov |
| Endpoint monitoring | Device activity, malware | Wazuh, CrowdStrike |
| Network threat detection | Suspicious traffic | Zeek, Suricata |
| Identity assessment | Access rights, MFA, dormant accounts | Entra ID, SailPoint |
| Privileged access assessment | Admin / service accounts | CyberArk |
| Data security assessment | Sensitive data exposure | Microsoft Purview |
| API security testing | API controls and abuse | ZAP + enterprise API tools |
| AI security assessment | LLM / agent weaknesses | Garak, PyRIT |
| Compliance assessment | Control implementation | Prowler, OpenSCAP |
| Manual assessment | Pen-test / audit findings | Evidence ingestion |

---

### 3. Category-Driven Screens & Data Presentation

Every major screen must support multi-category filtering and pivoting:

- **Executive Command Centre** — Risk and findings broken down by Security Domain, Business Unit, Issue Type, and Ownership coverage.
- **Finding 360°** — Single pane that simultaneously displays all applicable categories (Domain + Surface + Origin + ATT&CK + Issue Type + Owner + Evidence + Risk + Remediation status).
- **Asset 360° + Knowledge Graph** — Visual and tabular views filterable by any category combination; blast radius calculated across categories.
- **Exposure Management** — Ranked list with columns/filters for every major category.
- **Role-Specific Views** — Each role sees only the categories and data slices relevant to their RACI responsibilities, while still being able to drill into related categories.
- **Threat Intelligence View** — Organised by ATT&CK tactics/techniques, threat actors, campaigns, and linked findings by domain/surface.
- **Remediation Queue** — Groupable and filterable by Domain, Owner, Issue Type, SLA status, and Verification status.

---

### 4. Data Model Requirement (Category-Native)

Every finding, asset, and action record must store and expose:

- Primary Security Domain + secondary domains
- Affected Entity / Surface tags (multi-value)
- Threat Origin
- MITRE ATT&CK technique(s)
- Issue Type
- Detection Source / Scan Category
- Business Criticality / Impact category
- Ownership (Responsible + Accountable + RACI)
- Lifecycle stage
- Evidence references
- Contextual risk score + confidence

The knowledge graph must support efficient traversal and aggregation across all these category dimensions.

---

### 5. AI Behaviour by Category

Specialist agents must be category-aware:

- Classification Agent tags findings into all applicable categories.
- Risk Prioritisation Agent weights scores differently by domain and surface.
- Ownership Agent resolves Responsible/Accountable using category + asset relationships.
- Remediation Agent selects playbooks appropriate to the combination of Domain + Issue Type + Surface.
- Executive Intelligence Agent generates summaries broken down by the most important categories for leadership.

---

### 6. Success Criteria (Category Visibility)

The platform succeeds when:

- Any user can answer “Show me all critical issues in Cloud Security that are Misconfigurations affecting Production Payment services owned by Team X” in one or two clicks.
- Every Finding 360° view simultaneously surfaces all relevant category dimensions without requiring the user to leave the screen.
- Role-specific command centres are pure projections of the same category-tagged data, not separate siloed dashboards.
- Coverage, ownership, SLA, and verification metrics are available as breakdowns by every major category.

---

This category-centric structure is now the governing requirement. All subsequent design, data modelling, UI, AI agent behaviour, and reporting must prioritise clear, multi-dimensional categorisation and presentation of cybersecurity data.