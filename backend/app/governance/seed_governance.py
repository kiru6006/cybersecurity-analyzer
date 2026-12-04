import json
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.governance.models import (
    BreachNotificationClock,
    ControlDefinition,
    RiskAcceptance,
)


def seed_governance_and_compliance(db: Session) -> None:
    now = datetime.now(UTC)
    apex = "tenant-apex-bank"
    deccan = "tenant-deccan-fin"

    db.add_all(
        [
            ControlDefinition(
                control_code="DPDP-Sec8(5)",
                framework="DPDP Act 2023",
                title="Reasonable Security Safeguards to Prevent Personal Data Breach",
                domain_category="data",
            ),
            ControlDefinition(
                control_code="DPDP-Sec16-Residency",
                framework="DPDP Act 2023",
                title="Cross-Border Personal Data Processing & Residency Restriction",
                domain_category="ai_llm",
            ),
            ControlDefinition(
                control_code="CERT-In-6h",
                framework="CERT-In Directions",
                title="Mandatory 6-Hour Cyber Incident Reporting to CERT-In",
                domain_category="secops",
            ),
            ControlDefinition(
                control_code="RBI-CSF-4.2",
                framework="RBI Cyber Framework",
                title="Protection of Customer Payment & Settlement Data Repositories",
                domain_category="cloud",
            ),
            ControlDefinition(
                control_code="RBI-AppSec-3.1",
                framework="RBI Cyber Framework",
                title="Secure Application Development & Third-Party Component Governance",
                domain_category="supply_chain",
            ),
            ControlDefinition(
                control_code="RBI-IAM-2.4",
                framework="RBI Cyber Framework",
                title="Strong Phishing-Resistant Multi-Factor Authentication on Payment Switches",
                domain_category="iam",
            ),
            ControlDefinition(
                control_code="ISO27001-A.8.8",
                framework="ISO/IEC 27001:2022",
                title="Management of Technical Vulnerabilities",
                domain_category="infra",
            ),
            ControlDefinition(
                control_code="ISO27001-A.8.24",
                framework="ISO/IEC 27001:2022",
                title="Use of Cryptography & Access Control on Storage",
                domain_category="cloud",
            ),
            ControlDefinition(
                control_code="OWASP-LLM01",
                framework="OWASP AI / LLM Top 10",
                title="Prompt Injection & Untrusted Input Isolation",
                domain_category="ai_llm",
            ),
            ControlDefinition(
                control_code="OWASP-LLM02",
                framework="OWASP AI / LLM Top 10",
                title="Sensitive Information & PII Redaction Before Model Inference",
                domain_category="ai_llm",
            ),
        ]
    )

    db.add_all(
        [
            # Pending time-bound exception awaiting CISO/DPO approval (BR-04 SoD)
            RiskAcceptance(
                id="exc-apex-pending",
                tenant_id=apex,
                finding_id="fnd-apex-002",
                requester_id="usr-apex-appsec",
                approver_id=None,
                justification="Temporary 14-day exception while upstream auth-codec 4.8.2 patch completes UAT regression; WAF virtual patch #44012 active.",
                compensating_controls_json=json.dumps(["WAF Virtual Patch #44012", "Rate-Limit 20 req/s per IP"]),
                duration_days=14,
                expires_at=now + timedelta(days=14),
                status="PENDING",
            ),
            # Already-overdue approved exception to exercise Use Case 5 Expiry Sweep -> Reopen (cyber-spec §15)
            RiskAcceptance(
                id="exc-apex-expired",
                tenant_id=apex,
                finding_id="fnd-apex-005",
                requester_id="usr-apex-cloud",
                approver_id="usr-apex-ciso",
                justification="Initial 7-day sandbox grace window — now past mandatory expiry timestamp.",
                compensating_controls_json=json.dumps(["Egress logging"]),
                duration_days=7,
                expires_at=now - timedelta(hours=12),
                status="APPROVED",
            ),
            RiskAcceptance(
                id="exc-deccan-901",
                tenant_id=deccan,
                finding_id="fnd-deccan-901",
                requester_id="usr-deccan-soc",
                approver_id=None,
                justification="Deccan isolated exception.",
                compensating_controls_json=json.dumps(["Internal VPC only"]),
                duration_days=30,
                expires_at=now + timedelta(days=30),
                status="PENDING",
            ),
        ]
    )

    db.add_all(
        [
            BreachNotificationClock(
                id="brc-apex-certin",
                tenant_id=apex,
                finding_id="fnd-apex-003",
                obligation_code="CERT-In-6h",
                authority_name="Indian Computer Emergency Response Team (CERT-In)",
                window_hours=6,
                hours_remaining=2.5,
                dsr_impacted_subjects=0,
                status="TICKING",
            ),
            BreachNotificationClock(
                id="brc-apex-dpdp",
                tenant_id=apex,
                finding_id="fnd-apex-001",
                obligation_code="DPDP-Sec8(5)",
                authority_name="Data Protection Board of India & RBI CSITE",
                window_hours=72,
                hours_remaining=58.0,
                dsr_impacted_subjects=14200,
                status="TICKING",
            ),
        ]
    )
    db.commit()
