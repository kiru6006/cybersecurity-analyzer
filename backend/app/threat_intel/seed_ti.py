import json

from sqlalchemy.orm import Session

from app.threat_intel.models import (
    CorrelatedIncident,
    CveIntel,
    ThreatActorCampaign,
)


def seed_threat_intelligence(db: Session) -> None:
    db.add_all(
        [
            CveIntel(
                cve_id="CVE-2025-31002",
                cvss_base=9.8,
                epss_score=0.94,
                in_cisa_kev=True,
                kev_due_date="2026-12-18",
                affected_product="auth-codec@4.7.0 (Retail NetBanking Auth API)",
                summary="Pre-authentication unsafe deserialisation actively exploited in financial API attacks.",
            ),
            CveIntel(
                cve_id="CVE-2024-55591",
                cvss_base=9.6,
                epss_score=0.91,
                in_cisa_kev=True,
                kev_due_date="2026-12-10",
                affected_product="Perimeter VPN OS 7.2.4 (mum-dmz-vpn-gw-01)",
                summary="Authentication bypass and command injection on WAN management interface.",
            ),
            CveIntel(
                cve_id="CVE-2026-41990",
                cvss_base=8.8,
                epss_score=0.79,
                in_cisa_kev=True,
                kev_due_date="2026-12-24",
                affected_product="openssl@3.1.2 (UPI Reconcile Worker)",
                summary="Buffer over-read in X.509 certificate chain verification.",
            ),
            CveIntel(
                cve_id="CVE-2026-10412",
                cvss_base=5.3,
                epss_score=0.02,
                in_cisa_kev=False,
                kev_due_date=None,
                affected_product="internal-dev-logger@1.4.0",
                summary="Low-exploitability log formatting issue on isolated dev workload.",
            ),
        ]
    )

    db.add_all(
        [
            ThreatActorCampaign(
                id="act-scattered-cloud",
                actor_name="Scattered-Spider-Cloud",
                origin_profile="Financially motivated identity & cloud intrusion cluster",
                target_sectors_json=json.dumps(["banking", "fintech", "telecom"]),
                mitre_techniques_json=json.dumps(["T1621", "T1078.004", "T1530"]),
                active_campaign="Operation PushHarvest — MFA fatigue to S3 settlement exfiltration",
                description="Targets IdP push-MFA fatigue on treasury/payment ops roles and pivots to misconfigured cloud storage buckets.",
            ),
            ThreatActorCampaign(
                id="act-volt-edge",
                actor_name="UNC-PerimeterStorm",
                origin_profile="External edge-appliance exploitation actor",
                target_sectors_json=json.dumps(["banking", "critical_infrastructure"]),
                mitre_techniques_json=json.dumps(["T1133", "T1190", "T1059", "T1059.004"]),
                active_campaign="DMZ Gateway Zero-Day Pivot",
                description="Chains WAN VPN pre-auth exploits into internal microservice RCE.",
            ),
            ThreatActorCampaign(
                id="act-shadow-prompt",
                actor_name="ShadowAI-Exfil-Risk",
                origin_profile="Governance & third-party LLM data-leakage vector",
                target_sectors_json=json.dumps(["banking", "healthcare"]),
                mitre_techniques_json=json.dumps(["AML.T0024", "T1567"]),
                active_campaign="Unredacted RAG Residency Drift",
                description="Exposes regulated KYC/PII transcripts through ungoverned external model endpoints.",
            ),
        ]
    )

    db.add_all(
        [
            CorrelatedIncident(
                id="inc-apex-101",
                tenant_id="tenant-apex-bank",
                title="Correlated Kill-Chain: RTGS MFA Push-Bombing + Public UPI Settlement Bucket Exposure",
                attributed_actor="Scattered-Spider-Cloud",
                finding_ids_json=json.dumps(["fnd-apex-003", "fnd-apex-001"]),
                mitre_chain_json=json.dumps(["T1621 (MFA Request Generation)", "T1078.004 (Cloud Accounts)", "T1530 (Data from Cloud Storage)"]),
                severity="critical",
                blast_radius_summary="Compromised RTGS principal holds IAM read path to prod-upi-settlement-archive-s3 (Tier-0 UPI Settlement Engine).",
            ),
            CorrelatedIncident(
                id="inc-apex-102",
                tenant_id="tenant-apex-bank",
                title="Perimeter-to-App Exposure Path: Edge VPN Gateway -> Retail NetBanking KEV RCE",
                attributed_actor="UNC-PerimeterStorm",
                finding_ids_json=json.dumps(["fnd-apex-004", "fnd-apex-002"]),
                mitre_chain_json=json.dumps(["T1133 (External Remote Services)", "T1190 (Exploit Public-Facing App)", "T1059 (Command Execution)"]),
                severity="critical",
                blast_radius_summary="mum-dmz-vpn-gw-01 routes directly to retail-netbanking-auth-service carrying reachable KEV deserialisation flaw.",
            ),
            CorrelatedIncident(
                id="inc-deccan-901",
                tenant_id="tenant-deccan-fin",
                title="Deccan Isolated Compliance Drift",
                attributed_actor="Configuration Drift",
                finding_ids_json=json.dumps(["fnd-deccan-901"]),
                mitre_chain_json=json.dumps(["T1040"]),
                severity="medium",
                blast_radius_summary="Isolated to Deccan FinCorp tenant.",
            ),
        ]
    )
    db.commit()
