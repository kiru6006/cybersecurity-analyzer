import json

from sqlalchemy.orm import Session

from app.core.taxonomy import IssueType, RoleSlug, SecurityDomain
from app.remediation.models import ExternalTicketSync, Playbook, RemediationPlan
from app.tenancy.models import User


def seed_remediation_workflows(db: Session) -> None:
    apex = "tenant-apex-bank"
    deccan = "tenant-deccan-fin"

    # Departed employee persona for leaver re-routing workflow (DOC-11 / DOC-16)
    db.add(
        User(
            id="usr-apex-leaver",
            tenant_id=apex,
            email="ex.engineer@apexbank.in",
            full_name="Sameer Joshi (Departed Engineer)",
            role=RoleSlug.CLOUD_DEVSECOPS,
            team_id="team-edge-infra",
            mfa_verified=False,
        )
    )

    db.add_all(
        [
            Playbook(
                id="pb-apex-cloud-s3",
                tenant_id=apex,
                code="PB-CLOUD-001",
                name="Lock Down Public Cloud Storage & Rotate Reader Roles",
                version=3,
                status="PUBLISHED",
                target_domain=SecurityDomain.CLOUD,
                target_issue_type=IssueType.MISCONFIGURATION,
                steps_json=json.dumps(
                    [
                        "1. Apply aws_s3_bucket_public_access_block via Terraform PR",
                        "2. Revoke wildcard principal bucket policy statements",
                        "3. Rotate settlement reader IAM credentials",
                        "4. Run Prowler check s3_bucket_public_access verification",
                    ]
                ),
                rollback_instruction="Restore previous Terraform state version if UPI batch settlement stalls.",
                author_id="usr-apex-cloud",
                approver_id="usr-apex-ciso",
                executions_count=14,
                verified_success_rate=96.4,
            ),
            Playbook(
                id="pb-apex-sca-kev",
                tenant_id=apex,
                code="PB-SCA-002",
                name="Emergency CISA KEV Dependency Patch & WAF Virtual Rule",
                version=2,
                status="PUBLISHED",
                target_domain=SecurityDomain.SUPPLY_CHAIN,
                target_issue_type=IssueType.VULNERABILITY,
                steps_json=json.dumps(
                    [
                        "1. Deploy WAF virtual patch rule blocking exploit payload",
                        "2. Pin patched dependency in lockfile and merge CI PR",
                        "3. Rebuild container image and verify via Trivy SBOM scan",
                    ]
                ),
                rollback_instruction="Roll back deployment tag while retaining WAF virtual patch.",
                author_id="usr-apex-appsec",
                approver_id="usr-apex-ciso",
                executions_count=9,
                verified_success_rate=100.0,
            ),
            Playbook(
                id="pb-apex-iam-mfa",
                tenant_id=apex,
                code="PB-IAM-003",
                name="Contain MFA Push-Bombing & Enforce FIDO2 Number-Matching",
                version=1,
                status="DRAFT",
                target_domain=SecurityDomain.IAM,
                target_issue_type=IssueType.INCIDENT,
                steps_json=json.dumps(
                    [
                        "1. Revoke all active OAuth/OIDC refresh tokens for principal",
                        "2. Enforce FIDO2/WebAuthn conditional access policy",
                        "3. Re-verify Entra SignInLogs for 24h clean window",
                    ]
                ),
                rollback_instruction="Grant temporary 2h break-glass conditional access bypass with SOC L3 monitoring.",
                author_id="usr-apex-soc",
                approver_id=None,
                executions_count=0,
                verified_success_rate=100.0,
            ),
        ]
    )

    db.add_all(
        [
            RemediationPlan(
                id="rem-apex-001",
                tenant_id=apex,
                finding_id="fnd-apex-001",
                playbook_id="pb-apex-cloud-s3",
                assigned_team_id="team-payments-cloud",
                assigned_user_id="usr-apex-cloud",
                status="IN_PROGRESS",
                blocker_reason=None,
                prevention_control="OPA CI/CD policy denying aws_s3_bucket_public_access_block=false",
            ),
            RemediationPlan(
                id="rem-apex-002",
                tenant_id=apex,
                finding_id="fnd-apex-002",
                playbook_id="pb-apex-sca-kev",
                assigned_team_id="team-netbanking-app",
                assigned_user_id="usr-apex-appsec",
                status="BLOCKED",
                blocker_reason="Upstream auth-codec 4.8.2 vendor checksum verification pending",
                prevention_control="GitHub Dependabot + Trivy KEV merge-gate in CI",
            ),
            RemediationPlan(
                id="rem-apex-004",
                tenant_id=apex,
                finding_id="fnd-apex-004",
                playbook_id=None,
                assigned_team_id="team-edge-infra",
                assigned_user_id="usr-apex-leaver",
                status="IN_PROGRESS",
                blocker_reason="Assigned engineer departed organisation — awaiting leaver re-routing",
                prevention_control="Disable WAN management interface in golden firewall template",
            ),
            RemediationPlan(
                id="rem-deccan-901",
                tenant_id=deccan,
                finding_id="fnd-deccan-901",
                playbook_id=None,
                assigned_team_id="team-deccan-sec",
                assigned_user_id="usr-deccan-soc",
                status="PLANNED",
                blocker_reason=None,
                prevention_control="Enforce TLS 1.3 parameter group",
            ),
        ]
    )

    db.add(
        ExternalTicketSync(
            id="tkt-apex-001",
            tenant_id=apex,
            remediation_plan_id="rem-apex-001",
            finding_id="fnd-apex-001",
            provider="jira",
            external_key="JIRA-PAYSEC-1042",
            sync_status="SYNCED",
        )
    )
    db.commit()
