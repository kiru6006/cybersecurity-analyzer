import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.auth.security import get_current_principal
from app.core.db import get_db
from app.findings.models import Asset, Finding
from app.graph.models import GraphEdge, GraphNode
from app.graph.repository import SqlGraphRepository, _serialize_edge, _serialize_node
from app.rbac.policy import Principal, can_perform, can_view_finding
from app.tenancy.models import BusinessUnit, Team


def _serialize_asset(asset: Asset, team: Team | None, bu: BusinessUnit | None, open_findings: list[Finding]) -> dict:
    return {
        "id": asset.id,
        "tenant_id": asset.tenant_id,
        "name": asset.name,
        "asset_type": asset.asset_type,
        "business_service": asset.business_service,
        "business_unit_id": asset.business_unit_id,
        "business_unit_name": bu.name if bu else asset.business_unit_id,
        "criticality_tier": bu.criticality_tier if bu else "tier_1",
        "owner_team_id": asset.owner_team_id,
        "owner_team_name": team.name if team else None,
        "owner_resolution_source": asset.owner_resolution_source,
        "environment": asset.environment,
        "internet_exposed": asset.internet_exposed,
        "data_classification": asset.data_classification,
        "open_findings_count": len(open_findings),
        "max_risk_score": max((f.risk_score for f in open_findings), default=0),
    }


def build_graph_and_assets_router() -> APIRouter:
    router = APIRouter(tags=["assets-and-graph"])

    @router.get("/assets")
    def list_assets(
        asset_type: str | None = None,
        internet_exposed: bool | None = None,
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
                action="assets.list",
                resource_type="asset",
                resource_id="*",
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied asset intelligence visibility"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied asset visibility")

        assets = db.scalars(select(Asset).where(Asset.tenant_id == principal.tenant_id)).all()
        teams = {t.id: t for t in db.scalars(select(Team).where(Team.tenant_id == principal.tenant_id))}
        bus = {b.id: b for b in db.scalars(select(BusinessUnit).where(BusinessUnit.tenant_id == principal.tenant_id))}
        findings = [
            f
            for f in db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id))
            if f.lifecycle_stage != "closed"
        ]
        by_asset: dict[str, list[Finding]] = {}
        for f in findings:
            by_asset.setdefault(f.asset_id, []).append(f)

        result: list[dict] = []
        for a in assets:
            if asset_type and a.asset_type != asset_type:
                continue
            if internet_exposed is not None and a.internet_exposed != internet_exposed:
                continue
            if unowned_only and a.owner_team_id is not None:
                continue
            result.append(_serialize_asset(a, teams.get(a.owner_team_id or ""), bus.get(a.business_unit_id), by_asset.get(a.id, [])))

        result.sort(key=lambda item: (item["max_risk_score"], item["open_findings_count"]), reverse=True)
        return result

    @router.get("/assets/{asset_id}")
    def get_asset_360(
        asset_id: str,
        max_hops: int = 3,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="assets.get",
                resource_type="asset",
                resource_id=asset_id,
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied Asset 360 access"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied Asset 360 access")

        asset = db.get(Asset, asset_id)
        if asset is None or asset.tenant_id != principal.tenant_id:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="assets.get",
                resource_type="asset",
                resource_id=asset_id,
                outcome="SECURITY_DENY" if asset is not None else "NOT_FOUND",
                detail={"cross_tenant_blocked": asset is not None},
            )
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

        team = db.get(Team, asset.owner_team_id) if asset.owner_team_id else None
        bu = db.get(BusinessUnit, asset.business_unit_id)
        linked_findings = [
            f
            for f in db.scalars(
                select(Finding)
                .where(Finding.tenant_id == principal.tenant_id, Finding.asset_id == asset.id)
                .order_by(Finding.risk_score.desc())
            )
            if can_view_finding(
                principal,
                resource_tenant_id=f.tenant_id,
                primary_domain=f.primary_domain,
                owner_team_id=f.owner_team_id,
            )
        ]

        repo = SqlGraphRepository(db)
        subgraph = repo.traverse_subgraph(principal.tenant_id, f"node-asset-{asset.id}", max_hops=max_hops)
        controls = sorted({ctrl for f in linked_findings for ctrl in json.loads(f.compliance_controls_json)})

        base = _serialize_asset(
            asset,
            team,
            bu,
            [f for f in linked_findings if f.lifecycle_stage != "closed"],
        )
        base["findings"] = [
            {
                "id": f.id,
                "title": f.title,
                "primary_domain": f.primary_domain,
                "issue_type": f.issue_type,
                "business_impact": f.business_impact,
                "risk_score": f.risk_score,
                "lifecycle_stage": f.lifecycle_stage,
                "verified_rescan": f.verified_rescan,
            }
            for f in linked_findings
        ]
        base["compliance_controls"] = controls
        base["subgraph"] = subgraph
        return base

    @router.get("/findings/{finding_id}/graph")
    def get_finding_blast_radius(
        finding_id: str,
        max_hops: int = 3,
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied graph access")

        f = db.get(Finding, finding_id)
        if f is None or f.tenant_id != principal.tenant_id:
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="findings.graph",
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

        repo = SqlGraphRepository(db)
        return repo.traverse_subgraph(principal.tenant_id, f"node-finding-{f.id}", max_hops=max_hops)

    @router.get("/graph/overview")
    def get_knowledge_graph_overview(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="graph.overview",
                resource_type="graph",
                resource_id="*",
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied Knowledge Graph visibility"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied Knowledge Graph visibility")

        nodes = db.scalars(select(GraphNode).where(GraphNode.tenant_id == principal.tenant_id)).all()
        edges = db.scalars(select(GraphEdge).where(GraphEdge.tenant_id == principal.tenant_id)).all()
        repo = SqlGraphRepository(db)
        return {
            "tenant_id": principal.tenant_id,
            "nodes": [_serialize_node(n) for n in nodes],
            "edges": [_serialize_edge(e) for e in edges],
            "weak_links": repo.compute_weak_links(principal.tenant_id),
        }

    return router
