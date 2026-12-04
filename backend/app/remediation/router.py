import json
import random

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.auth.security import get_current_principal
from app.core.db import get_db
from app.core.master_taxonomy import MASTER_TAXONOMY_L1_L5, SCOPE_METRICS
from app.findings.models import Finding
from app.rbac.policy import (
    Principal,
    can_perform,
    check_separation_of_duties,
)
from app.remediation.models import (
    ExternalTicketSync,
    Playbook,
    RemediationPlan,
    SlaEscalation,
)
from app.tenancy.models import User


class LeaverReassignRequest(BaseModel):
    departed_user_id: str
    fallback_user_id: str


class TicketSyncRequest(BaseModel):
    provider: str = "jira"  # jira | servicenow | slack


class ManualEscalationRequest(BaseModel):
    reason: str = "Analyst requested immediate accountable-owner review"


def build_remediation_router() -> APIRouter:
    router = APIRouter(tags=["remediation-and-playbooks"])

    @router.get("/taxonomy/hierarchy")
    def get_master_taxonomy_hierarchy() -> dict:
        return {
            "scope_metrics": SCOPE_METRICS,
            "hierarchy": MASTER_TAXONOMY_L1_L5,
        }

    @router.get("/remediation/overview")
    def get_remediation_overview(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="remediation.overview",
                resource_type="remediation",
                resource_id="*",
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied remediation workspace"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied remediation workspace")

        users = {u.id: u.full_name for u in db.scalars(select(User).where(User.tenant_id == principal.tenant_id))}
        playbooks = db.scalars(
            select(Playbook).where(Playbook.tenant_id == principal.tenant_id).order_by(Playbook.code.asc())
        ).all()
        plans = db.scalars(
            select(RemediationPlan).where(RemediationPlan.tenant_id == principal.tenant_id)
        ).all()
        escalations = db.scalars(
            select(SlaEscalation)
            .where(SlaEscalation.tenant_id == principal.tenant_id)
            .order_by(SlaEscalation.created_at.desc())
        ).all()
        tickets = db.scalars(
            select(ExternalTicketSync).where(ExternalTicketSync.tenant_id == principal.tenant_id)
        ).all()
        tickets_by_plan: dict[str, list[dict]] = {}
        for t in tickets:
            tickets_by_plan.setdefault(t.remediation_plan_id, []).append(
                {
                    "id": t.id,
                    "provider": t.provider,
                    "external_key": t.external_key,
                    "sync_status": t.sync_status,
                }
            )

        return {
            "tenant_id": principal.tenant_id,
            "playbooks": [
                {
                    "id": pb.id,
                    "code": pb.code,
                    "name": pb.name,
                    "version": pb.version,
                    "status": pb.status,
                    "target_domain": pb.target_domain,
                    "target_issue_type": pb.target_issue_type,
                    "steps": json.loads(pb.steps_json),
                    "rollback_instruction": pb.rollback_instruction,
                    "author_id": pb.author_id,
                    "approver_id": pb.approver_id,
                    "executions_count": pb.executions_count,
                    "verified_success_rate": pb.verified_success_rate,
                }
                for pb in playbooks
            ],
            "plans": [
                {
                    "id": p.id,
                    "finding_id": p.finding_id,
                    "playbook_id": p.playbook_id,
                    "assigned_team_id": p.assigned_team_id,
                    "assigned_user_id": p.assigned_user_id,
                    "assigned_user_name": users.get(p.assigned_user_id, p.assigned_user_id),
                    "status": p.status,
                    "blocker_reason": p.blocker_reason,
                    "prevention_control": p.prevention_control,
                    "external_tickets": tickets_by_plan.get(p.id, []),
                }
                for p in plans
            ],
            "escalations": [
                {
                    "id": e.id,
                    "finding_id": e.finding_id,
                    "level": e.level,
                    "escalated_to": e.escalated_to,
                    "reason": e.reason,
                    "created_iso": e.created_at.isoformat(),
                }
                for e in escalations
            ],
        }

    @router.post("/remediation/playbooks/{playbook_id}/publish")
    def publish_playbook(
        playbook_id: str,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "approval:decide"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot publish playbooks")

        pb = db.get(Playbook, playbook_id)
        if pb is None or pb.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")

        sod_ok, sod_reason = check_separation_of_duties(principal, requester_id=pb.author_id)
        if not sod_ok:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="playbook.publish",
                resource_type="playbook",
                resource_id=pb.id,
                outcome="SOD_VIOLATION",
                detail={"author_id": pb.author_id},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=sod_reason)

        pb.status = "PUBLISHED"
        pb.approver_id = principal.user_id
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="playbook.published",
            resource_type="playbook",
            resource_id=pb.id,
            outcome="ALLOW",
            detail={"code": pb.code, "version": pb.version},
        )
        return {"id": pb.id, "code": pb.code, "status": pb.status, "approver_id": pb.approver_id}

    @router.post("/remediation/sla-sweep")
    def run_progressive_sla_sweep(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied SLA sweep")

        existing_pairs = {
            (e.finding_id, e.level)
            for e in db.scalars(select(SlaEscalation).where(SlaEscalation.tenant_id == principal.tenant_id))
        }
        open_findings = [
            f
            for f in db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id))
            if f.lifecycle_stage != "closed"
        ]

        created: list[dict] = []
        for f in open_findings:
            raci = json.loads(f.raci_json)
            if f.owner_team_id is None and (f.id, "UNOWNED_4H") not in existing_pairs:
                esc = SlaEscalation(
                    tenant_id=principal.tenant_id,
                    finding_id=f.id,
                    level="UNOWNED_4H",
                    escalated_to=raci.get("accountable", "Domain Lead"),
                    reason="Finding lacks resolved owner team; 4h domain-lead SLA triggered (BR-01)",
                )
                db.add(esc)
                existing_pairs.add((f.id, "UNOWNED_4H"))
                created.append({"finding_id": f.id, "level": "UNOWNED_4H"})

            if f.sla_hours_remaining < 0 and (f.id, "BREACH") not in existing_pairs:
                esc = SlaEscalation(
                    tenant_id=principal.tenant_id,
                    finding_id=f.id,
                    level="BREACH",
                    escalated_to="CISO + Accountable Executive",
                    reason=f"SLA breached by {abs(f.sla_hours_remaining)}h without verified closure",
                )
                db.add(esc)
                existing_pairs.add((f.id, "BREACH"))
                created.append({"finding_id": f.id, "level": "BREACH"})
            elif 0 <= f.sla_hours_remaining <= 4 and (f.id, "80_PCT_WARNING") not in existing_pairs:
                esc = SlaEscalation(
                    tenant_id=principal.tenant_id,
                    finding_id=f.id,
                    level="80_PCT_WARNING",
                    escalated_to=raci.get("accountable", "Accountable Owner"),
                    reason=f"Only {f.sla_hours_remaining}h remaining before SLA breach threshold",
                )
                db.add(esc)
                existing_pairs.add((f.id, "80_PCT_WARNING"))
                created.append({"finding_id": f.id, "level": "80_PCT_WARNING"})

        db.commit()
        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="sla.sweep_completed",
            resource_type="tenant",
            resource_id=principal.tenant_id,
            outcome="ALLOW",
            detail={"new_escalations": len(created)},
        )
        return {"evaluated_findings": len(open_findings), "new_escalations": created}

    @router.post("/remediation/findings/{finding_id}/escalate")
    def escalate_finding(
        finding_id: str,
        req: ManualEscalationRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:triage"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot escalate findings")

        finding = db.get(Finding, finding_id)
        if finding is None or finding.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        existing = db.scalar(
            select(SlaEscalation).where(
                SlaEscalation.tenant_id == principal.tenant_id,
                SlaEscalation.finding_id == finding_id,
                SlaEscalation.level == "MANUAL",
            )
        )
        if existing is not None:
            return {
                "id": existing.id,
                "finding_id": existing.finding_id,
                "level": existing.level,
                "escalated_to": existing.escalated_to,
                "status": "ALREADY_ESCALATED",
            }

        raci = json.loads(finding.raci_json)
        escalation = SlaEscalation(
            tenant_id=principal.tenant_id,
            finding_id=finding.id,
            level="MANUAL",
            escalated_to=raci.get("accountable", "CISO + Accountable Owner"),
            reason=req.reason,
        )
        db.add(escalation)
        db.commit()
        db.refresh(escalation)
        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="finding.manually_escalated",
            resource_type="finding",
            resource_id=finding.id,
            outcome="ALLOW",
            detail={"escalated_to": escalation.escalated_to, "reason": req.reason},
        )
        return {
            "id": escalation.id,
            "finding_id": finding.id,
            "level": escalation.level,
            "escalated_to": escalation.escalated_to,
            "status": "ESCALATED",
        }

    @router.post("/remediation/leaver-reassignment")
    def reassign_departed_owner(
        req: LeaverReassignRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:triage") and not can_perform(principal, "approval:decide"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot reassign departed owners")

        fallback = db.get(User, req.fallback_user_id)
        if fallback is None or fallback.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Fallback user not found in tenant")

        plans = db.scalars(
            select(RemediationPlan).where(
                RemediationPlan.tenant_id == principal.tenant_id,
                RemediationPlan.assigned_user_id == req.departed_user_id,
            )
        ).all()
        reassigned_ids: list[str] = []
        for p in plans:
            p.assigned_user_id = fallback.id
            p.blocker_reason = None
            reassigned_ids.append(p.id)
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="ownership.leaver_rerouted",
            resource_type="user",
            resource_id=req.departed_user_id,
            outcome="ALLOW",
            detail={"fallback_user_id": fallback.id, "reassigned_plans": reassigned_ids},
        )
        return {"reassigned_count": len(reassigned_ids), "reassigned_plans": reassigned_ids}

    @router.post("/remediation/plans/{plan_id}/sync-ticket")
    def sync_external_ticket(
        plan_id: str,
        req: TicketSyncRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:triage") and not can_perform(principal, "approval:decide"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot push ITSM write-backs")

        plan = db.get(RemediationPlan, plan_id)
        if plan is None or plan.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation plan not found")

        provider = req.provider.lower()
        if provider not in {"jira", "servicenow", "slack"}:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unsupported ITSM/ChatOps provider")

        prefix = {"jira": "JIRA-SEC", "servicenow": "SNOW-INC", "slack": "SLACK-WARROOM"}[provider]
        ext_key = f"{prefix}-{random.randint(2000, 9999)}"
        ticket = ExternalTicketSync(
            tenant_id=principal.tenant_id,
            remediation_plan_id=plan.id,
            finding_id=plan.finding_id,
            provider=provider,
            external_key=ext_key,
            sync_status="SYNCED",
        )
        db.add(ticket)
        db.commit()
        db.refresh(ticket)

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="integration.write_back",
            resource_type="external_ticket",
            resource_id=ticket.id,
            outcome="ALLOW",
            detail={"provider": provider, "external_key": ext_key, "plan_id": plan.id},
        )
        return {
            "id": ticket.id,
            "plan_id": plan.id,
            "provider": provider,
            "external_key": ext_key,
            "sync_status": ticket.sync_status,
        }

    return router
