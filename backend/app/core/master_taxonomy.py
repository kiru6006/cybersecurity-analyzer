"""Central Cybersecurity Taxonomy Engine (cyber-new.md Parts A–I).
Consolidates 9 source infographics into:
- 20 L1 Application Modules
- 117 L2 Submodules
- 18 L3 Common Intelligence Capabilities
- 24 L4 Operational Problem -> Detection -> Owner -> Solution Mappings
- 35 L5 Security Tool & Technology Registry Entries
"""

L1_MODULES_CATALOG: list[dict] = [
    {
        "domain": "physical",
        "label": "Physical Security",
        "submodules": ["Facility Access Control", "CCTV & Sensor Telemetry", "Data Centre Cage Integrity", "Hardware Tamper Protection", "Visitor & Courier Logs"],
    },
    {
        "domain": "network",
        "label": "Network & Zero Trust Security",
        "submodules": ["Perimeter Firewall Posture", "Micro-Segmentation", "Zero Trust Network Access (ZTNA)", "DNS & East-West Traffic", "DDoS Mitigation", "VPN & Remote Gateways"],
    },
    {
        "domain": "endpoint",
        "label": "Endpoint & Device Security",
        "submodules": ["EDR Telemetry", "Malware & Ransomware Containment", "Host Configuration Baseline", "USB & Removable Media", "Mobile & BYOD Posture", "Unauthorized Software Control"],
    },
    {
        "domain": "iam",
        "label": "Identity & Access Management",
        "submodules": ["SSO & OIDC Federation", "Phishing-Resistant FIDO2 MFA", "Conditional Access Policies", "Joiner-Mover-Leaver Lifecycle", "Access Certification & Entitlements", "Dormant Account Hygiene"],
    },
    {
        "domain": "pam",
        "label": "Privileged Access Management",
        "submodules": ["Just-in-Time Elevation", "Session Recording & Vaulting", "Service Account Governance", "Domain Admin Tiering", "Break-Glass Emergency Access", "SSH & Ephemeral Certificates"],
    },
    {
        "domain": "appsec",
        "label": "Application & Web Security",
        "submodules": ["SAST Code Analysis", "DAST Runtime Probing", "Input Validation & Output Encoding", "Authentication & Session Logic", "Business Logic Abuse", "WAF & Virtual Patching"],
    },
    {
        "domain": "api",
        "label": "API Security",
        "submodules": ["API Inventory & Shadow APIs", "Object-Level Authorization (BOLA)", "Schema & Payload Validation", "Token Scope & Rate Limiting", "Partner Gateway Security", "GraphQL & gRPC Controls"],
    },
    {
        "domain": "data",
        "label": "Data & Cryptographic Security",
        "submodules": ["Sensitive Data Discovery & Classification", "Data Loss Prevention (DLP)", "Database Activity Monitoring", "Encryption at Rest & Transit", "PKI & TLS Certificate Lifecycle", "KMS & HSM Key Rotation"],
    },
    {
        "domain": "cloud",
        "label": "Cloud & Platform Security",
        "submodules": ["CSPM Posture Management", "Storage Bucket Public Access Block", "CIEM Cloud Entitlements", "VPC & Security Group Drift", "Serverless Function Security", "Multi-Cloud Residency Guardrails"],
    },
    {
        "domain": "infra",
        "label": "Infrastructure & OS Security",
        "submodules": ["OS Hardening (CIS Benchmarks)", "Kernel & Hypervisor Patching", "Bastion & Management Plane Isolation", "NTP & Core Infrastructure", "Backup Immutability & Restore Drills", "Legacy System Isolation"],
    },
    {
        "domain": "container_k8s",
        "label": "Container & Kubernetes Security",
        "submodules": ["Base Image Scanning", "Kubernetes RBAC & Admission Control", "Pod Security Standards", "Runtime eBPF Monitoring", "Registry Signing (Cosign)", "Service Mesh mTLS"],
    },
    {
        "domain": "devsecops",
        "label": "DevSecOps & Pipeline Security",
        "submodules": ["IaC Scanning (Terraform/Helm)", "Secret Detection in Commits", "CI/CD Runner Hardening", "Branch Protection & CODEOWNERS", "Artifact Provenance (SLSA)", "Pre-Merge Policy Gates"],
    },
    {
        "domain": "supply_chain",
        "label": "Software Supply Chain Security",
        "submodules": ["SCA Transitive Dependency Analysis", "CycloneDX / SPDX SBOM Lifecycle", "Typosquatting & Malicious Packages", "Vendor Artifact Checksum Verification", "Open-Source License & Abandonware Risk", "Pinned Lockfile Governance"],
    },
    {
        "domain": "vuln_mgmt",
        "label": "Vulnerability & Exposure Management",
        "submodules": ["Authenticated Vulnerability Scanning", "CISA KEV & EPSS Prioritisation", "External Attack Surface Management (EASM)", "Reachability Verification", "Patch SLA Tracking", "Compensating Control Validation"],
    },
    {
        "domain": "secops",
        "label": "Security Operations & Incident Response",
        "submodules": ["OCSF Alert Normalisation", "Multi-Stage Incident Correlation", "Detection Engineering (Sigma)", "Digital Forensics & Triage", "Containment & Eradication Playbooks", "Post-Incident Review & Lessons"],
    },
    {
        "domain": "threat_intel",
        "label": "Threat Intelligence & Hunting",
        "submodules": ["MITRE ATT&CK Mapping", "Adversary Campaign Attribution", "IOC Feed Enrichment", "Hypothesis-Driven Threat Hunting", "Dark Web & Brand Monitoring", "Sector Early-Warning Advisories"],
    },
    {
        "domain": "human",
        "label": "Human Security & Insider Risk",
        "submodules": ["Phishing & Quishing Simulation", "BEC & Deepfake Impersonation Defence", "One-Click User Report Loop", "UEBA Insider Anomaly Detection", "Contractor Offboarding Hygiene", "Role-Targeted Security Coaching"],
    },
    {
        "domain": "ai_llm",
        "label": "AI, LLM & Agentic Security",
        "submodules": ["Direct & Indirect Prompt Injection", "Outbound PII Redaction Gateway", "Read-Only Agent Tool Allowlisting", "Model & Prompt Version Registry", "Shadow-AI Discovery & Egress Control", "Mandatory Evidence Citation Gate"],
    },
    {
        "domain": "ot_iot",
        "label": "OT, IoT & Third-Party Ecosystem",
        "submodules": ["Industrial ICS/SCADA Segmentation", "Connected IoT Firmware Inventory", "Third-Party Vendor Security Posture", "Air-Gapped Telemetry Collectors", "Shadow IT SaaS Discovery"],
    },
    {
        "domain": "grc",
        "label": "Governance, Risk, Compliance & Resilience",
        "submodules": ["DPDP Act 2023 & Residency Controls", "CERT-In 6h & RBI/SEBI Obligations", "ISO 27001 & NIST CSF 2.0 Mapping", "Time-Bound Risk Exceptions", "Legal Chain-of-Custody Packs"],
    },
]

COMMON_INTELLIGENCE_CAPABILITIES_L3: list[str] = [
    "Problem Intelligence",
    "Source Intelligence",
    "Detection Intelligence",
    "Asset Intelligence",
    "Threat Intelligence",
    "Evidence Intelligence",
    "Root Cause Intelligence",
    "Risk Intelligence",
    "Business Intelligence",
    "Ownership Intelligence",
    "Solution Intelligence",
    "Remediation Intelligence",
    "Dependency Intelligence",
    "SLA Intelligence",
    "Verification Intelligence",
    "Prevention Intelligence",
    "Compliance Intelligence",
    "AI Intelligence",
]

OPERATIONAL_PATTERNS_L4: list[dict] = [
    {"category": "physical", "problem": "Unauthorised facility access", "detection": "Access logs, CCTV", "owner": "Physical Security", "solution": "Investigate and restrict badge access"},
    {"category": "network", "problem": "Insecure perimeter firewall rule", "detection": "Firewall config audit", "owner": "Network Security", "solution": "Tighten ingress rules & remove any-any"},
    {"category": "network", "problem": "Weak east-west segmentation", "detection": "Zeek/Suricata flow analysis", "owner": "Network Engineering", "solution": "Enforce VLAN / Zero-Trust micro-segmentation"},
    {"category": "iam", "problem": "Excessive cloud/AD entitlements", "detection": "CIEM / Entra entitlement review", "owner": "Enterprise IAM Operations", "solution": "Right-size role to least privilege"},
    {"category": "endpoint", "problem": "Malware / reverse-shell execution", "detection": "Wazuh EDR process telemetry", "owner": "Endpoint Security", "solution": "Isolate host & terminate process tree"},
    {"category": "infra", "problem": "Unpatched perimeter VPN RCE", "detection": "Wazuh / authenticated vuln scan", "owner": "Network & Perimeter Infra", "solution": "Disable WAN mgmt plane & patch firmware"},
    {"category": "appsec", "problem": "SQL injection / unsafe query", "detection": "Semgrep SAST / ZAP DAST", "owner": "Application Engineering", "solution": "Parameterize queries & add regression test"},
    {"category": "api", "problem": "Broken object-level authorisation", "detection": "API security testing", "owner": "API Engineering", "solution": "Enforce tenant/object ownership check"},
    {"category": "supply_chain", "problem": "Reachable CISA KEV dependency", "detection": "Trivy SBOM SCA + KEV feed", "owner": "Product Security / Squad", "solution": "Pin patched version & deploy WAF virtual rule"},
    {"category": "cloud", "problem": "Public cloud storage PII exposure", "detection": "Prowler CSPM", "owner": "Payments Cloud Platform", "solution": "Enable S3 PublicAccessBlock & rotate IAM role"},
    {"category": "data", "problem": "Sensitive PII exfiltration", "detection": "Purview DLP / egress monitor", "owner": "Data Security", "solution": "Revoke token & block unauthorised destination"},
    {"category": "data", "problem": "Expired or weak TLS configuration", "detection": "Certificate & TLS posture scan", "owner": "Platform Engineering", "solution": "Enforce TLS 1.3 & automate ACME renewal"},
    {"category": "human", "problem": "Phishing / MFA push-bombing", "detection": "User report + IdP sign-in logs", "owner": "SOC + IAM Operations", "solution": "Revoke sessions & require FIDO2 number-matching"},
    {"category": "vuln_mgmt", "problem": "High-EPSS unpatched service", "detection": "Scanner + EPSS/KEV scorer", "owner": "Vulnerability Management", "solution": "Prioritise emergency patch within 24h SLA"},
    {"category": "threat_intel", "problem": "Active adversary IOC hit", "detection": "MISP / OpenCTI correlation", "owner": "Threat Intelligence", "solution": "Push perimeter block & hunt historical logs"},
    {"category": "secops", "problem": "Impossible-travel privileged login", "detection": "SIEM / OCSF correlation", "owner": "SOC L2", "solution": "Step-up verify user & contain session"},
    {"category": "secops", "problem": "Multi-stage ransomware precursor", "detection": "EDR + NDR kill-chain correlation", "owner": "CSIRT / Incident Commander", "solution": "Execute containment playbook & snapshot forensics"},
    {"category": "secops", "problem": "Uncollected forensic evidence gap", "detection": "Custody integrity check", "owner": "Digital Forensics", "solution": "Capture hashed memory/log bundle to WORM"},
    {"category": "grc", "problem": "Expired risk acceptance exception", "detection": "Governance expiry sweep", "owner": "GRC / Control Owner", "solution": "Reopen finding & enforce remediation SLA"},
    {"category": "ai_llm", "problem": "Indirect prompt injection & PII leak", "detection": "Garak / AI Security Guard", "owner": "AI Security Lead", "solution": "Route via DPDP PII redactor & read-only tool gate"},
    {"category": "ot_iot", "problem": "Third-party vendor SBOM exposure", "detection": "Vendor risk & SBOM intake", "owner": "Vendor Risk Manager", "solution": "Isolate integration token & track supplier SLA"},
    {"category": "devsecops", "problem": "Hardcoded secret in Git commit", "detection": "Gitleaks pre-receive / CI scan", "owner": "DevSecOps", "solution": "Revoke credential immediately & move to Vault"},
    {"category": "ot_iot", "problem": "Unmanaged shadow VM / IoT asset", "detection": "Attack-surface & CMDB diff", "owner": "IT Governance", "solution": "Assign CMDB owner within 4h or quarantine"},
    {"category": "infra", "problem": "Backup restoration drill failure", "detection": "Quarterly DR recovery test", "owner": "Infrastructure Resilience", "solution": "Fix snapshot pipeline & re-verify RTO/RPO"},
]

TOOL_REGISTRY_L5: list[str] = [
    "Wazuh", "Trivy", "Prowler", "Semgrep", "OWASP ZAP",
    "Nuclei", "Gitleaks", "Checkov", "Grype", "Syft",
    "Suricata", "Zeek", "OpenVAS", "Velociraptor", "osquery",
    "OpenCTI", "MISP", "TheHive", "Shuffle", "Cortex",
    "Keycloak", "Open Policy Agent", "HashiCorp Vault", "Cosign", "Falco",
    "Garak", "PyRIT", "LangGraph", "Langfuse", "Microsoft Purview",
    "Entra ID Protection", "CyberArk", "SailPoint", "OpenTelemetry", "Grafana",
]

MASTER_TAXONOMY_L1_L5: list[dict] = [
    {
        "l1_domain": m["domain"],
        "l1_label": m["label"],
        "l2_subcategory": m["submodules"][0],
        "l2_count": len(m["submodules"]),
        "l3_capability": COMMON_INTELLIGENCE_CAPABILITIES_L3[idx % len(COMMON_INTELLIGENCE_CAPABILITIES_L3)],
        "l4_issue": OPERATIONAL_PATTERNS_L4[idx % len(OPERATIONAL_PATTERNS_L4)]["problem"],
        "l5_tools": TOOL_REGISTRY_L5[(idx * 2) % len(TOOL_REGISTRY_L5) : ((idx * 2) % len(TOOL_REGISTRY_L5)) + 3] or TOOL_REGISTRY_L5[:3],
        "default_owner": OPERATIONAL_PATTERNS_L4[idx % len(OPERATIONAL_PATTERNS_L4)]["owner"],
    }
    for idx, m in enumerate(L1_MODULES_CATALOG)
]

SCOPE_METRICS = {
    "source_infographics_consolidated": 9,
    "application_modules_l1": len(L1_MODULES_CATALOG),  # 20
    "submodules_l2": sum(len(m["submodules"]) for m in L1_MODULES_CATALOG),  # 117
    "common_intelligence_capabilities_l3": len(COMMON_INTELLIGENCE_CAPABILITIES_L3),  # 18
    "operational_problem_solution_patterns_l4": len(OPERATIONAL_PATTERNS_L4),  # 24
    "tool_registry_entries_l5": len(TOOL_REGISTRY_L5),  # 35
}
