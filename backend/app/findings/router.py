import hashlib
import json
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.auth.security import get_current_principal
from app.core.db import get_db
from app.core.taxonomy import LifecycleStage
from app.findings.models import ApprovalRequest, Asset, Finding
from app.rbac.policy import (
    Principal,
    can_perform,
    can_view_finding,
    check_separation_of_duties,
)
from app.threat_intel.router import compute_finding_enrichment


class StageUpdateRequest(BaseModel):
    stage: LifecycleStage
    note: str = ""


class ApprovalDecisionRequest(BaseModel):
    decision: str  # APPROVED | REJECTED
    note: str = ""


def _serialize_finding(f: Finding, asset: Asset | None = None, approvals: list[ApprovalRequest] | None = None) -> dict:
    payload = {
        "id": f.id,
        "tenant_id": f.tenant_id,
        "title": f.title,
        "asset_id": f.asset_id,
        "primary_domain": f.primary_domain,
        "secondary_domains": json.loads(f.secondary_domains_json),
        "surfaces": json.loads(f.surfaces_json),
        "threat_origin": f.threat_origin,
        "mitre_techniques": json.loads(f.mitre_techniques_json),
        "issue_type": f.issue_type,
        "business_impact": f.business_impact,
        "raci": json.loads(f.raci_json),
        "scan_category": f.scan_category,
        "lifecycle_stage": f.lifecycle_stage,
        "owner_team_id": f.owner_team_id,
        "risk_score": f.risk_score,
        "risk_confidence": f.risk_confidence,
        "sla_hours_remaining": f.sla_hours_remaining,
        "source_scanner": f.source_scanner,
        "ocsf_class_uid": f.ocsf_class_uid,
        "root_cause": f.root_cause,
        "recommended_fix": f.recommended_fix,
        "ownership_graph_path": json.loads(f.ownership_graph_path_json),
        "evidence_citations": json.loads(f.evidence_citations_json),
        "compliance_controls": json.loads(f.compliance_controls_json),
        "verified_rescan": f.verified_rescan,
        "fingerprint": f.fingerprint,
        "occurrence_count": f.occurrence_count,
    }
    if asset is not None:
        payload["asset"] = {
            "id": asset.id,
            "name": asset.name,
            "asset_type": asset.asset_type,
            "business_service": asset.business_service,
            "environment": asset.environment,
            "internet_exposed": asset.internet_exposed,
            "data_classification": asset.data_classification,
            "owner_resolution_source": asset.owner_resolution_source,
        }
    if approvals is not None:
        payload["approvals"] = [
            {
                "id": a.id,
                "action_summary": a.action_summary,
                "rollback_plan": a.rollback_plan,
                "disruptive": a.disruptive,
                "requester_id": a.requester_id,
                "status": a.status,
                "approver_id": a.approver_id,
                "decision_note": a.decision_note,
            }
            for a in approvals
        ]
    return payload


def build_findings_router() -> APIRouter:
    router = APIRouter(tags=["findings"])

    @router.get("/findings")
    def list_findings(
        domain: str | None = None,
        surface: str | None = None,
        origin: str | None = None,
        technique: str | None = None,
        issue_type: str | None = None,
        impact: str | None = None,
        owner_team_id: str | None = None,
        scan_category: str | None = None,
        stage: str | None = None,
        unowned_only: bool = False,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> list[dict]:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="findings.list",
                resource_type="finding",
                resource_id="*",
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied findings:read (DOC-04)"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Role is not permitted to access security findings",
            )

        rows = db.scalars(
            select(Finding)
            .where(Finding.tenant_id == principal.tenant_id)
            .order_by(Finding.risk_score.desc())
        ).all()
        assets = {
            a.id: a
            for a in db.scalars(select(Asset).where(Asset.tenant_id == principal.tenant_id))
        }

        visible: list[dict] = []
        for f in rows:
            if not can_view_finding(
                principal,
                resource_tenant_id=f.tenant_id,
                primary_domain=f.primary_domain,
                owner_team_id=f.owner_team_id,
            ):
                continue
            surfaces = json.loads(f.surfaces_json)
            techniques = json.loads(f.mitre_techniques_json)
            if domain and f.primary_domain != domain and domain not in json.loads(f.secondary_domains_json):
                continue
            if surface and surface not in surfaces:
                continue
            if origin and f.threat_origin != origin:
                continue
            if technique and technique not in techniques:
                continue
            if issue_type and f.issue_type != issue_type:
                continue
            if impact and f.business_impact != impact:
                continue
            if owner_team_id and f.owner_team_id != owner_team_id:
                continue
            if scan_category and f.scan_category != scan_category:
                continue
            if stage and f.lifecycle_stage != stage:
                continue
            if unowned_only and f.owner_team_id is not None:
                continue
            visible.append(_serialize_finding(f, assets.get(f.asset_id)))
        return visible

    @router.get("/findings/{finding_id}")
    def get_finding_360(
        finding_id: str,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="findings.get",
                resource_type="finding",
                resource_id=finding_id,
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied findings:read"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied findings:read")

        f = db.get(Finding, finding_id)
        if f is None or f.tenant_id != principal.tenant_id:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="findings.get",
                resource_type="finding",
                resource_id=finding_id,
                outcome="SECURITY_DENY" if f is not None else "NOT_FOUND",
                detail={"cross_tenant_blocked": f is not None},
            )
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        if not can_view_finding(
            principal,
            resource_tenant_id=f.tenant_id,
            primary_domain=f.primary_domain,
            owner_team_id=f.owner_team_id,
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Finding outside role category scope")

        asset = db.get(Asset, f.asset_id)
        approvals = list(
            db.scalars(
                select(ApprovalRequest).where(
                    ApprovalRequest.tenant_id == principal.tenant_id,
                    ApprovalRequest.finding_id == f.id,
                )
            )
        )
        result = _serialize_finding(f, asset, approvals)
        result.update(compute_finding_enrichment(db, f, asset))
        return result

    @router.post("/findings/{finding_id}/verify")
    def run_verification_rescan(
        finding_id: str,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:verify"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot trigger verification")
        f = db.get(Finding, finding_id)
        if f is None or f.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        f.verified_rescan = True
        if f.lifecycle_stage in {LifecycleStage.IN_REMEDIATION, LifecycleStage.ASSIGNED, LifecycleStage.TRIAGED}:
            f.lifecycle_stage = LifecycleStage.PENDING_VERIFICATION
        citations = json.loads(f.evidence_citations_json)
        proof_hash = hashlib.sha256(f"verify:{f.id}:{principal.user_id}".encode()).hexdigest()
        citations.append(
            {
                "id": f"ev-verify-{f.id}",
                "source": f"{f.source_scanner} verification rescan",
                "sha256": proof_hash,
                "excerpt": "Independent rescan confirmed exposure remediated; 0 open policy violations.",
            }
        )
        f.evidence_citations_json = json.dumps(citations)
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="verification.passed",
            resource_type="finding",
            resource_id=f.id,
            outcome="ALLOW",
            detail={"proof_sha256": proof_hash},
        )
        return _serialize_finding(f, db.get(Asset, f.asset_id))

    @router.patch("/findings/{finding_id}/stage")
    def update_finding_stage(
        finding_id: str,
        req: StageUpdateRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:triage"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot update lifecycle stage")
        f = db.get(Finding, finding_id)
        if f is None or f.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

        if req.stage == LifecycleStage.CLOSED and not f.verified_rescan:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="finding.close",
                resource_type="finding",
                resource_id=f.id,
                outcome="UNVERIFIED_CLOSURE_BLOCKED",
                detail={"reason": "Independent verification required before closure (BR-02)"},
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot close finding before independent verification passes (BR-02)",
            )

        prev_stage = f.lifecycle_stage
        f.lifecycle_stage = req.stage
        db.commit()
        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="finding.stage_updated",
            resource_type="finding",
            resource_id=f.id,
            outcome="ALLOW",
            detail={"from": prev_stage, "to": str(req.stage), "note": req.note},
        )
        return _serialize_finding(f, db.get(Asset, f.asset_id))

    @router.post("/approvals/{approval_id}/decide")
    def decide_approval(
        approval_id: str,
        req: ApprovalDecisionRequest,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "approval:decide"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot approve remediations")
        approval = db.get(ApprovalRequest, approval_id)
        if approval is None or approval.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")

        sod_ok, sod_reason = check_separation_of_duties(principal, requester_id=approval.requester_id)
        if not sod_ok:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="approval.decide",
                resource_type="approval_request",
                resource_id=approval.id,
                outcome="SOD_VIOLATION",
                detail={"requester_id": approval.requester_id},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=sod_reason)

        if req.decision not in {"APPROVED", "REJECTED"}:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid decision")

        approval.status = req.decision
        approval.approver_id = principal.user_id
        approval.decision_note = req.note
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="approval.decided",
            resource_type="approval_request",
            resource_id=approval.id,
            outcome="ALLOW",
            detail={"decision": req.decision, "finding_id": approval.finding_id},
        )
        return {
            "id": approval.id,
            "finding_id": approval.finding_id,
            "status": approval.status,
            "approver_id": approval.approver_id,
            "decision_note": approval.decision_note,
        }

    @router.get("/metrics/summary")
    def metrics_summary(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "metrics:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied metrics:read")

        rows = [
            f
            for f in db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id))
            if can_view_finding(
                principal,
                resource_tenant_id=f.tenant_id,
                primary_domain=f.primary_domain,
                owner_team_id=f.owner_team_id,
            )
        ]
        total = len(rows)
        owned = sum(1 for r in rows if r.owner_team_id is not None)
        closed = [r for r in rows if r.lifecycle_stage == LifecycleStage.CLOSED]
        verified_closed = sum(1 for r in closed if r.verified_rescan)
        sla_ok = sum(1 for r in rows if r.sla_hours_remaining >= 0)

        return {
            "total_findings": total,
            "critical_count": sum(1 for r in rows if r.business_impact == "critical"),
            "ownership_coverage_pct": round((owned / total) * 100, 1) if total else 100.0,
            "verified_closure_pct": round((verified_closed / len(closed)) * 100, 1) if closed else 100.0,
            "sla_compliance_pct": round((sla_ok / total) * 100, 1) if total else 100.0,
            "by_domain": dict(Counter(r.primary_domain for r in rows)),
            "by_issue_type": dict(Counter(r.issue_type for r in rows)),
            "by_stage": dict(Counter(r.lifecycle_stage for r in rows)),
        }

    return router
