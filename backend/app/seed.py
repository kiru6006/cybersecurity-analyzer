import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai_agents.seed_ai import seed_ai_governance
from app.audit.service import append_audit_event
from app.core.taxonomy import (
    BusinessImpact,
    IssueType,
    LifecycleStage,
    RoleSlug,
    ScanCategory,
    SecurityDomain,
    Surface,
    ThreatOrigin,
)
from app.connectors.seed_connectors import seed_connectors_and_blindspots
from app.findings.models import ApprovalRequest, Asset, Finding
from app.governance.seed_governance import seed_governance_and_compliance
from app.graph.seed_topology import seed_graph_topology
from app.remediation.seed_remediation import seed_remediation_workflows
from app.tenancy.models import BusinessUnit, Team, Tenant, User
from app.threat_intel.seed_ti import seed_threat_intelligence


def seed_demo_data(db: Session) -> None:
    if db.scalar(select(Tenant.id).limit(1)) is not None:
        return

    db.add_all(
        [
            Tenant(id="tenant-apex-bank", name="Apex Bank India", sector="banking", residency_region="ap-south-1"),
            Tenant(id="tenant-deccan-fin", name="Deccan FinCorp", sector="nbfc", residency_region="ap-south-1"),
        ]
    )
    db.add_all(
        [
            BusinessUnit(id="bu-payments", tenant_id="tenant-apex-bank", name="Digital Payments & UPI", criticality_tier="tier_0"),
            BusinessUnit(id="bu-retail", tenant_id="tenant-apex-bank", name="Retail NetBanking", criticality_tier="tier_0"),
            BusinessUnit(id="bu-shared-it", tenant_id="tenant-apex-bank", name="Enterprise Cloud & IT", criticality_tier="tier_1"),
            BusinessUnit(id="bu-deccan-core", tenant_id="tenant-deccan-fin", name="Lending Core", criticality_tier="tier_0"),
        ]
    )
    db.add_all(
        [
            Team(id="team-payments-cloud", tenant_id="tenant-apex-bank", business_unit_id="bu-payments", name="Payments Cloud Platform", owner_source="cloud_tags+cmdb"),
            Team(id="team-netbanking-app", tenant_id="tenant-apex-bank", business_unit_id="bu-retail", name="NetBanking Core Squad", owner_source="github_codeowners"),
            Team(id="team-iam-ops", tenant_id="tenant-apex-bank", business_unit_id="bu-shared-it", name="Enterprise IAM Operations", owner_source="entra_group_map"),
            Team(id="team-edge-infra", tenant_id="tenant-apex-bank", business_unit_id="bu-shared-it", name="Network & Perimeter Infra", owner_source="cmdb_service_catalog"),
            Team(id="team-deccan-sec", tenant_id="tenant-deccan-fin", business_unit_id="bu-deccan-core", name="Deccan Security Ops", owner_source="cmdb"),
        ]
    )
    db.add_all(
        [
            User(id="usr-apex-ciso", tenant_id="tenant-apex-bank", email="arjun.mehta@apexbank.in", full_name="Arjun Mehta (CISO)", role=RoleSlug.CISO, team_id=None),
            User(id="usr-apex-soc", tenant_id="tenant-apex-bank", email="priya.nair@apexbank.in", full_name="Priya Nair (SOC L2)", role=RoleSlug.SOC_ANALYST, team_id=None),
            User(id="usr-apex-cloud", tenant_id="tenant-apex-bank", email="rohan.kulkarni@apexbank.in", full_name="Rohan Kulkarni (Cloud Lead)", role=RoleSlug.CLOUD_DEVSECOPS, team_id="team-payments-cloud"),
            User(id="usr-apex-appsec", tenant_id="tenant-apex-bank", email="divya.iyer@apexbank.in", full_name="Divya Iyer (AppSec Lead)", role=RoleSlug.APPSEC_ENGINEER, team_id="team-netbanking-app"),
            User(id="usr-apex-grc", tenant_id="tenant-apex-bank", email="kavita.rao@apexbank.in", full_name="Kavita Rao (DPO & GRC)", role=RoleSlug.GRC_DPO, team_id=None),
            User(id="usr-apex-admin", tenant_id="tenant-apex-bank", email="sysadmin@apexbank.in", full_name="Vikram Singh (Platform Admin)", role=RoleSlug.PLATFORM_ADMIN, team_id=None),
            User(id="usr-deccan-soc", tenant_id="tenant-deccan-fin", email="analyst@deccanfin.in", full_name="Neha Reddy (Deccan SOC)", role=RoleSlug.SOC_ANALYST, team_id="team-deccan-sec"),
        ]
    )

    db.add_all(
        [
            Asset(
                id="ast-pay-s3-settlement",
                tenant_id="tenant-apex-bank",
                name="prod-upi-settlement-archive-s3",
                asset_type="cloud_storage",
                business_service="UPI Settlement Engine",
                business_unit_id="bu-payments",
                owner_team_id="team-payments-cloud",
                owner_resolution_source="aws_tag:owner_team=team-payments-cloud",
                environment="production",
                internet_exposed=True,
                data_classification="payment_pii",
            ),
            Asset(
                id="ast-netbank-api",
                tenant_id="tenant-apex-bank",
                name="retail-netbanking-auth-service",
                asset_type="microservice_repo",
                business_service="Retail NetBanking",
                business_unit_id="bu-retail",
                owner_team_id="team-netbanking-app",
                owner_resolution_source="CODEOWNERS:/services/auth -> team-netbanking-app",
                environment="production",
                internet_exposed=True,
                data_classification="pii",
            ),
            Asset(
                id="ast-pay-ops-identity",
                tenant_id="tenant-apex-bank",
                name="svc-rtgs-reconcile@apexbank.in",
                asset_type="identity_principal",
                business_service="RTGS Treasury Switch",
                business_unit_id="bu-payments",
                owner_team_id="team-iam-ops",
                owner_resolution_source="entra_id:department=PaymentsOps",
                environment="production",
                internet_exposed=True,
                data_classification="financial_restricted",
            ),
            Asset(
                id="ast-edge-vpn-gw01",
                tenant_id="tenant-apex-bank",
                name="mum-dmz-vpn-gw-01",
                asset_type="network_appliance",
                business_service="Corporate Hybrid Perimeter",
                business_unit_id="bu-shared-it",
                owner_team_id="team-edge-infra",
                owner_resolution_source="cmdb:ci_id=CI-88412",
                environment="production",
                internet_exposed=True,
                data_classification="internal",
            ),
            Asset(
                id="ast-shadow-llm-proxy",
                tenant_id="tenant-apex-bank",
                name="unregistered-rag-inference-vm",
                asset_type="compute_vm",
                business_service="Unmapped Sandbox",
                business_unit_id="bu-shared-it",
                owner_team_id=None,
                owner_resolution_source="UNRESOLVED -> routed to Unowned Queue (BR-01)",
                environment="production",
                internet_exposed=True,
                data_classification="pii",
            ),
            Asset(
                id="ast-deccan-loan-db",
                tenant_id="tenant-deccan-fin",
                name="deccan-los-postgres-primary",
                asset_type="database",
                business_service="Loan Origination",
                business_unit_id="bu-deccan-core",
                owner_team_id="team-deccan-sec",
                owner_resolution_source="cmdb",
                environment="production",
                internet_exposed=False,
                data_classification="pii",
            ),
        ]
    )

    db.add_all(
        [
            Finding(
                id="fnd-apex-001",
                tenant_id="tenant-apex-bank",
                title="Publicly accessible UPI settlement archive bucket exposing payment PII",
                asset_id="ast-pay-s3-settlement",
                primary_domain=SecurityDomain.CLOUD,
                secondary_domains_json=json.dumps([SecurityDomain.DATA, SecurityDomain.GRC]),
                surfaces_json=json.dumps([Surface.CLOUD, Surface.DATABASE]),
                threat_origin=ThreatOrigin.CONFIG_FAILURE,
                mitre_techniques_json=json.dumps(["T1530", "T1190"]),
                issue_type=IssueType.MISCONFIGURATION,
                business_impact=BusinessImpact.CRITICAL,
                raci_json=json.dumps(
                    {
                        "responsible": "Rohan Kulkarni (Payments Cloud Platform)",
                        "accountable": "Cloud Security Lead",
                        "consulted": "Kavita Rao (DPO & GRC)",
                        "informed": "Arjun Mehta (CISO)",
                    }
                ),
                scan_category=ScanCategory.CSPM,
                lifecycle_stage=LifecycleStage.IN_REMEDIATION,
                owner_team_id="team-payments-cloud",
                risk_score=95,
                risk_confidence=0.98,
                sla_hours_remaining=14,
                source_scanner="Prowler AWS CSPM",
                ocsf_class_uid=2003,
                root_cause="Emergency Terraform apply in commit 94f2a1d disabled S3 BlockPublicAcls on prod-upi-settlement-archive-s3 without OPA policy check.",
                recommended_fix="Re-enable aws_s3_bucket_public_access_block (block_public_acls=true, restrict_public_buckets=true) and rotate pre-signed reader IAM role.",
                ownership_graph_path_json=json.dumps(
                    [
                        "Finding:fnd-apex-001",
                        "AFFECTS -> Asset:prod-upi-settlement-archive-s3",
                        "SUPPORTS -> Service:UPI Settlement Engine (Tier-0)",
                        "OWNED_BY -> Team:Payments Cloud Platform (aws_tag)",
                    ]
                ),
                evidence_citations_json=json.dumps(
                    [
                        {
                            "id": "ev-prowler-9981",
                            "source": "Prowler check s3_bucket_public_access",
                            "sha256": "8b7d4c19e0f2a3b4567890abcdef1234567890abcdef1234567890abcdef9981",
                            "excerpt": "BlockPublicAcls=false, BucketPolicy Principal='*' on s3://prod-upi-settlement-archive-s3",
                        },
                        {
                            "id": "ev-git-94f2a1d",
                            "source": "GitHub IaC commit 94f2a1d",
                            "sha256": "3c2a1b09e0f2a3b4567890abcdef1234567890abcdef1234567890abcdef2a1d",
                            "excerpt": "infra/upi/storage.tf:42 - block_public_acls changed true -> false",
                        },
                    ]
                ),
                compliance_controls_json=json.dumps(["DPDP-Sec8(5)", "RBI-CSF-4.2", "CERT-In-6h", "ISO27001-A.8.24"]),
                verified_rescan=False,
            ),
            Finding(
                id="fnd-apex-002",
                tenant_id="tenant-apex-bank",
                title="CISA KEV actively exploited RCE dependency in Retail NetBanking Auth API",
                asset_id="ast-netbank-api",
                primary_domain=SecurityDomain.SUPPLY_CHAIN,
                secondary_domains_json=json.dumps([SecurityDomain.APPSEC, SecurityDomain.API]),
                surfaces_json=json.dumps([Surface.APPLICATION, Surface.API, Surface.SUPPLY_CHAIN]),
                threat_origin=ThreatOrigin.SOFTWARE_WEAKNESS,
                mitre_techniques_json=json.dumps(["T1190", "T1059"]),
                issue_type=IssueType.VULNERABILITY,
                business_impact=BusinessImpact.CRITICAL,
                raci_json=json.dumps(
                    {
                        "responsible": "NetBanking Core Squad",
                        "accountable": "Divya Iyer (AppSec Lead)",
                        "consulted": "Priya Nair (SOC L2)",
                        "informed": "Arjun Mehta (CISO)",
                    }
                ),
                scan_category=ScanCategory.SCA,
                lifecycle_stage=LifecycleStage.ASSIGNED,
                owner_team_id="team-netbanking-app",
                risk_score=92,
                risk_confidence=0.95,
                sla_hours_remaining=19,
                source_scanner="Trivy SCA + CISA KEV",
                ocsf_class_uid=2002,
                root_cause="Direct reachable call to vulnerable deserialiser in auth token parser (EPSS 0.94, listed in CISA KEV).",
                recommended_fix="Bump transitive auth-codec package to >=4.8.2 via pinned lockfile PR and apply temporary WAF virtual patch rule #44012.",
                ownership_graph_path_json=json.dumps(
                    [
                        "Finding:fnd-apex-002",
                        "AFFECTS -> Repo:retail-netbanking-auth-service",
                        "CODEOWNERS -> Team:NetBanking Core Squad",
                    ]
                ),
                evidence_citations_json=json.dumps(
                    [
                        {
                            "id": "ev-trivy-4410",
                            "source": "Trivy SBOM scan build #1842",
                            "sha256": "1a2b3c4d5e6f7890abcdef1234567890abcdef1234567890abcdef1234564410",
                            "excerpt": "Pkg auth-codec@4.7.0 (KEV=true, EPSS=0.94) reachable from token_verify.py:88",
                        }
                    ]
                ),
                compliance_controls_json=json.dumps(["RBI-AppSec-3.1", "OWASP-2025-A03", "PCI-DSS-6.3.3"]),
                verified_rescan=False,
            ),
            Finding(
                id="fnd-apex-003",
                tenant_id="tenant-apex-bank",
                title="MFA push-bombing followed by anomalous impossible-travel token session on RTGS account",
                asset_id="ast-pay-ops-identity",
                primary_domain=SecurityDomain.IAM,
                secondary_domains_json=json.dumps([SecurityDomain.SECOPS, SecurityDomain.PAM]),
                surfaces_json=json.dumps([Surface.USER, Surface.IDENTITY]),
                threat_origin=ThreatOrigin.EXTERNAL,
                mitre_techniques_json=json.dumps(["T1621", "T1078.004"]),
                issue_type=IssueType.INCIDENT,
                business_impact=BusinessImpact.CRITICAL,
                raci_json=json.dumps(
                    {
                        "responsible": "Enterprise IAM Operations",
                        "accountable": "SOC Manager",
                        "consulted": "Priya Nair (SOC L2)",
                        "informed": "Arjun Mehta (CISO)",
                    }
                ),
                scan_category=ScanCategory.IDENTITY_ASSESSMENT,
                lifecycle_stage=LifecycleStage.TRIAGED,
                owner_team_id="team-iam-ops",
                risk_score=94,
                risk_confidence=0.96,
                sla_hours_remaining=3,
                source_scanner="Wazuh + Entra ID Protection",
                ocsf_class_uid=2004,
                root_cause="Legacy push-notification MFA policy allowed 14 consecutive prompts; session token minted from ASN outside India residency perimeter.",
                recommended_fix="Revoke active OAuth refresh tokens, enforce FIDO2/WebAuthn number-matching conditional access policy, and isolate source workstation.",
                ownership_graph_path_json=json.dumps(
                    [
                        "Finding:fnd-apex-003",
                        "AFFECTS -> Principal:svc-rtgs-reconcile@apexbank.in",
                        "MEMBER_OF -> EntraGroup:PaymentsOps -> Team:Enterprise IAM Operations",
                    ]
                ),
                evidence_citations_json=json.dumps(
                    [
                        {
                            "id": "ev-wazuh-7721",
                            "source": "Wazuh rule 100412 + Entra SignInLogs",
                            "sha256": "9f8e7d6c5b4a3210fedcba9876543210fedcba9876543210fedcba9876547721",
                            "excerpt": "14 MFA push denials in 180s followed by approval from IP 185.220.x.x",
                        }
                    ]
                ),
                compliance_controls_json=json.dumps(["CERT-In-6h", "RBI-IAM-2.4", "NIST-CSF-DE.CM-01"]),
                verified_rescan=False,
            ),
            Finding(
                id="fnd-apex-004",
                tenant_id="tenant-apex-bank",
                title="Unpatched perimeter VPN appliance exposed to pre-auth command injection",
                asset_id="ast-edge-vpn-gw01",
                primary_domain=SecurityDomain.INFRA,
                secondary_domains_json=json.dumps([SecurityDomain.NETWORK, SecurityDomain.VULN_MGMT]),
                surfaces_json=json.dumps([Surface.INFRASTRUCTURE, Surface.NETWORK]),
                threat_origin=ThreatOrigin.EXTERNAL,
                mitre_techniques_json=json.dumps(["T1133", "T1190"]),
                issue_type=IssueType.VULNERABILITY,
                business_impact=BusinessImpact.HIGH,
                raci_json=json.dumps(
                    {
                        "responsible": "Network & Perimeter Infra",
                        "accountable": "Infrastructure Lead",
                        "consulted": "SOC L2",
                        "informed": "CISO",
                    }
                ),
                scan_category=ScanCategory.INFRA_SCANNING,
                lifecycle_stage=LifecycleStage.PENDING_VERIFICATION,
                owner_team_id="team-edge-infra",
                risk_score=86,
                risk_confidence=0.91,
                sla_hours_remaining=-4,
                source_scanner="Wazuh Vulnerability Detector",
                ocsf_class_uid=2002,
                root_cause="Management interface left enabled on WAN interface running firmware 7.2.4 prior to emergency hotfix.",
                recommended_fix="Disable WAN management plane immediately and upgrade HA pair to firmware 7.2.9 during maintenance window.",
                ownership_graph_path_json=json.dumps(
                    [
                        "Finding:fnd-apex-004",
                        "AFFECTS -> Asset:mum-dmz-vpn-gw-01 (Weak Link: collapses 5 attack paths)",
                        "CMDB -> Team:Network & Perimeter Infra",
                    ]
                ),
                evidence_citations_json=json.dumps(
                    [
                        {
                            "id": "ev-vuln-3091",
                            "source": "Wazuh syscollector package inventory",
                            "sha256": "4d5e6f7a8b9c0123456789abcdef0123456789abcdef0123456789abcdef3091",
                            "excerpt": "os_release=7.2.4, wan_mgmt_https=enabled on port 8443",
                        }
                    ]
                ),
                compliance_controls_json=json.dumps(["ISO27001-A.8.8", "CIS-v8-7.4"]),
                verified_rescan=True,
            ),
            Finding(
                id="fnd-apex-005",
                tenant_id="tenant-apex-bank",
                title="Unregistered LLM RAG endpoint ingesting unredacted customer KYC transcripts",
                asset_id="ast-shadow-llm-proxy",
                primary_domain=SecurityDomain.AI_LLM,
                secondary_domains_json=json.dumps([SecurityDomain.DATA, SecurityDomain.GRC]),
                surfaces_json=json.dumps([Surface.AI, Surface.CLOUD]),
                threat_origin=ThreatOrigin.CONTROL_FAILURE,
                mitre_techniques_json=json.dumps(["AML.T0024", "T1567"]),
                issue_type=IssueType.COMPLIANCE_VIOLATION,
                business_impact=BusinessImpact.HIGH,
                raci_json=json.dumps(
                    {
                        "responsible": "UNOWNED (Escalated to AI Security Lead)",
                        "accountable": "Kavita Rao (DPO & GRC)",
                        "consulted": "Arjun Mehta (CISO)",
                        "informed": "CTO",
                    }
                ),
                scan_category=ScanCategory.AI_SECURITY,
                lifecycle_stage=LifecycleStage.NEW,
                owner_team_id=None,
                risk_score=84,
                risk_confidence=0.89,
                sla_hours_remaining=4,
                source_scanner="Garak AI Scanner + Cloud Egress Telemetry",
                ocsf_class_uid=2003,
                root_cause="Shadow VM provisioned outside IaC pipeline calling external non-India LLM endpoint without PII redaction gateway.",
                recommended_fix="Block egress to unapproved model endpoint, assign asset owner in CMDB, and route inference through internal DPDP redaction gateway.",
                ownership_graph_path_json=json.dumps(
                    [
                        "Finding:fnd-apex-005",
                        "AFFECTS -> Asset:unregistered-rag-inference-vm",
                        "OWNER_LOOKUP -> NONE (Escalation timer 4h active)",
                    ]
                ),
                evidence_citations_json=json.dumps(
                    [
                        {
                            "id": "ev-garak-1104",
                            "source": "Garak prompt-leakage & egress audit",
                            "sha256": "7c6b5a4938271605fedcba9876543210fedcba9876543210fedcba9876541104",
                            "excerpt": "Outbound TLS to non-resident inference API containing Aadhaar/PAN regex hits",
                        }
                    ]
                ),
                compliance_controls_json=json.dumps(["DPDP-Sec16-Residency", "OWASP-LLM02", "OWASP-LLM01"]),
                verified_rescan=False,
            ),
            Finding(
                id="fnd-deccan-901",
                tenant_id="tenant-deccan-fin",
                title="Deccan FinCorp isolated tenant database TLS 1.1 deprecation gap",
                asset_id="ast-deccan-loan-db",
                primary_domain=SecurityDomain.DATA,
                secondary_domains_json=json.dumps([SecurityDomain.INFRA]),
                surfaces_json=json.dumps([Surface.DATABASE]),
                threat_origin=ThreatOrigin.CONFIG_FAILURE,
                mitre_techniques_json=json.dumps(["T1040"]),
                issue_type=IssueType.MISCONFIGURATION,
                business_impact=BusinessImpact.MEDIUM,
                raci_json=json.dumps({"responsible": "Deccan Security Ops", "accountable": "Deccan CISO"}),
                scan_category=ScanCategory.DATA_SECURITY,
                lifecycle_stage=LifecycleStage.ASSIGNED,
                owner_team_id="team-deccan-sec",
                risk_score=58,
                risk_confidence=0.95,
                sla_hours_remaining=96,
                source_scanner="Prowler",
                ocsf_class_uid=2003,
                root_cause="Legacy JDBC parameter permits TLSv1.1 fallback.",
                recommended_fix="Enforce ssl_min_protocol_version='TLSv1.3'.",
                ownership_graph_path_json=json.dumps(["Finding:fnd-deccan-901 -> Team:Deccan Security Ops"]),
                evidence_citations_json=json.dumps(
                    [{"id": "ev-deccan-1", "source": "PG config", "sha256": "aa" * 32, "excerpt": "ssl_min_protocol_version=TLSv1.1"}]
                ),
                compliance_controls_json=json.dumps(["RBI-NBFC-TLS"]),
                verified_rescan=False,
            ),
        ]
    )

    db.add(
        ApprovalRequest(
            id="apr-apex-001",
            tenant_id="tenant-apex-bank",
            finding_id="fnd-apex-001",
            action_summary="Apply Terraform patch enabling S3 PublicAccessBlock & rotate settlement reader IAM role",
            rollback_plan="Revert Terraform state version #418 and restore previous role ARN within 90 seconds if settlement batch stalls.",
            disruptive=True,
            requester_id="usr-apex-cloud",
            status="PENDING",
        )
    )
    db.commit()
    seed_graph_topology(db)
    seed_connectors_and_blindspots(db)
    seed_threat_intelligence(db)
    seed_remediation_workflows(db)
    seed_ai_governance(db)
    seed_governance_and_compliance(db)

    append_audit_event(
        db,
        tenant_id="tenant-apex-bank",
        actor_id="system-seed",
        actor_role="system",
        action="platform.genesis_seed",
        resource_type="tenant",
        resource_id="tenant-apex-bank",
        outcome="ALLOW",
        detail={"seeded_findings": 5, "residency": "ap-south-1"},
    )
    append_audit_event(
        db,
        tenant_id="tenant-deccan-fin",
        actor_id="system-seed",
        actor_role="system",
        action="platform.genesis_seed",
        resource_type="tenant",
        resource_id="tenant-deccan-fin",
        outcome="ALLOW",
        detail={"seeded_findings": 1, "residency": "ap-south-1"},
    )
