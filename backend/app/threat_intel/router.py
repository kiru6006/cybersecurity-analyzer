import json
import re
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.auth.security import get_current_principal
from app.core.db import get_db
from app.findings.models import Asset, Finding
from app.graph.repository import SqlGraphRepository
from app.rbac.policy import Principal, can_perform, can_view_finding
from app.risk.engine import RiskInputs, evaluate_contextual_risk
from app.tenancy.models import BusinessUnit
from app.threat_intel.models import (
    CorrelatedIncident,
    CveIntel,
    ThreatActorCampaign,
)

CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class RiskSimulationRequest(BaseModel):
    cvss_base: float = Field(default=7.5, ge=0.0, le=10.0)
    epss_score: float = Field(default=0.35, ge=0.0, le=1.0)
    in_cisa_kev: bool = False
    internet_exposed: bool = False
    criticality_tier: str = "tier_1"
    data_classification: str = "confidential"
    has_compensating_control: bool = False
    reachable_services_count: int = Field(default=1, ge=0, le=20)
    issue_type: str = "vulnerability"
    regulatory_residency_trigger: bool = False


def compute_finding_enrichment(db: Session, finding: Finding, asset: Asset | None) -> dict:
    """Computes explainable 7-factor breakdown + matched threat actors & KEV/EPSS intel for Finding 360°."""
    bu = db.get(BusinessUnit, asset.business_unit_id) if asset else None
    tier = bu.criticality_tier if bu else "tier_1"

    # Match CVE intelligence from title/root_cause/evidence
    blob = f"{finding.title} {finding.root_cause} {finding.evidence_citations_json}"
    cve_hits = {m.upper() for m in CVE_REGEX.findall(blob)}
    cve_records = (
        list(db.scalars(select(CveIntel).where(CveIntel.cve_id.in_(cve_hits))))
        if cve_hits
        else []
    )

    in_kev = any(c.in_cisa_kev for c in cve_records) or ("KEV" in blob)
    epss = max((c.epss_score for c in cve_records), default=(0.94 if in_kev else 0.45))
    cvss = max((c.cvss_base for c in cve_records), default=(9.0 if finding.business_impact == "critical" else 7.2))

    repo = SqlGraphRepository(db)
    subgraph = repo.traverse_subgraph(finding.tenant_id, f"node-finding-{finding.id}", max_hops=3)
    reachable_svcs = max(1, len(subgraph["blast_radius_services"]))
    controls = json.loads(finding.compliance_controls_json)
    dpdp_residency = any("Residency" in c or "DPDP-Sec16" in c for c in controls)

    risk_breakdown = evaluate_contextual_risk(
        RiskInputs(
            cvss_base=cvss,
            epss_score=epss,
            in_cisa_kev=in_kev,
            internet_exposed=bool(asset and asset.internet_exposed),
            criticality_tier=tier,
            data_classification=asset.data_classification if asset else "confidential",
            has_compensating_control=finding.verified_rescan,
            reachable_services_count=reachable_svcs,
            issue_type=finding.issue_type,
            regulatory_residency_trigger=dpdp_residency,
        )
    )

    finding_techs = set(json.loads(finding.mitre_techniques_json))
    matched_actors: list[dict] = []
    for actor in db.scalars(select(ThreatActorCampaign)):
        actor_techs = set(json.loads(actor.mitre_techniques_json))
        overlap = sorted(finding_techs & actor_techs)
        if overlap:
            matched_actors.append(
                {
                    "actor_name": actor.actor_name,
                    "active_campaign": actor.active_campaign,
                    "matched_techniques": overlap,
                }
            )

    return {
        "risk_explanation": risk_breakdown,
        "matched_threat_actors": matched_actors,
        "cve_intelligence": [
            {
                "cve_id": c.cve_id,
                "cvss_base": c.cvss_base,
                "epss_score": c.epss_score,
                "in_cisa_kev": c.in_cisa_kev,
                "kev_due_date": c.kev_due_date,
                "summary": c.summary,
            }
            for c in cve_records
        ],
    }


def build_threat_intel_router() -> APIRouter:
    router = APIRouter(tags=["risk-and-threat-intel"])

    @router.post("/risk/simulate")
    def simulate_contextual_risk(
        req: RiskSimulationRequest,
        principal: Principal = Depends(get_current_principal),
    ) -> dict:
        if not can_perform(principal, "metrics:read"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied risk simulation")
        return evaluate_contextual_risk(RiskInputs(**req.model_dump()))

    @router.post("/risk/recalculate")
    def recalculate_tenant_risks(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:triage"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot recalculate tenant risk scores")

        findings = db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id)).all()
        assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.tenant_id == principal.tenant_id))}
        updated_count = 0
        for f in findings:
            enrichment = compute_finding_enrichment(db, f, assets.get(f.asset_id))
            expl = enrichment["risk_explanation"]
            if f.risk_score != expl["score"] or f.business_impact != expl["band"]:
                f.risk_score = expl["score"]
                f.business_impact = expl["band"]
                updated_count += 1
        db.commit()

        append_audit_event(
            db,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="risk.recalculated",
            resource_type="tenant",
            resource_id=principal.tenant_id,
            outcome="ALLOW",
            detail={"evaluated": len(findings), "updated": updated_count},
        )
        return {"evaluated": len(findings), "updated": updated_count}

    @router.get("/threat-intel/overview")
    def get_threat_intel_overview(
        principal: Principal = Depends(get_current_principal),
        db: Session = Depends(get_db),
    ) -> dict:
        if not can_perform(principal, "findings:read"):
            append_audit_event(
                db,
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="threat_intel.overview",
                resource_type="threat_intel",
                resource_id="*",
                outcome="SECURITY_DENY",
                detail={"reason": "Role denied Threat Intelligence visibility"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role denied Threat Intelligence visibility")

        visible_findings = [
            f
            for f in db.scalars(select(Finding).where(Finding.tenant_id == principal.tenant_id))
            if can_view_finding(
                principal,
                resource_tenant_id=f.tenant_id,
                primary_domain=f.primary_domain,
                owner_team_id=f.owner_team_id,
            )
        ]
        visible_ids = {f.id for f in visible_findings}

        # 1. MITRE ATT&CK Exposure Heatmap
        tech_buckets: dict[str, dict] = defaultdict(lambda: {"count": 0, "domains": set(), "finding_ids": []})
        for f in visible_findings:
            if f.lifecycle_stage == "closed":
                continue
            for t in json.loads(f.mitre_techniques_json):
                b = tech_buckets[t]
                b["count"] += 1
                b["domains"].add(f.primary_domain)
                b["finding_ids"].append(f.id)

        mitre_heatmap = [
            {
                "technique_id": tech,
                "open_findings_count": data["count"],
                "domains": sorted(data["domains"]),
                "finding_ids": data["finding_ids"],
            }
            for tech, data in sorted(tech_buckets.items(), key=lambda kv: kv[1]["count"], reverse=True)
        ]

        # 2. Adversary-Exposure Matrix (actor -> techniques -> exposed tenant findings)
        actors_out: list[dict] = []
        for actor in db.scalars(select(ThreatActorCampaign)):
            a_techs = set(json.loads(actor.mitre_techniques_json))
            exposed = [
                {"id": f.id, "title": f.title, "risk_score": f.risk_score}
                for f in visible_findings
                if f.lifecycle_stage != "closed" and (set(json.loads(f.mitre_techniques_json)) & a_techs)
            ]
            actors_out.append(
                {
                    "id": actor.id,
                    "actor_name": actor.actor_name,
                    "origin_profile": actor.origin_profile,
                    "active_campaign": actor.active_campaign,
                    "description": actor.description,
                    "techniques": sorted(a_techs),
                    "exposed_findings_count": len(exposed),
                    "exposed_findings": exposed,
                }
            )
        actors_out.sort(key=lambda item: item["exposed_findings_count"], reverse=True)

        # 3. Tenant-isolated Correlated Multi-Stage Incidents
        incidents_out: list[dict] = []
        for inc in db.scalars(select(CorrelatedIncident).where(CorrelatedIncident.tenant_id == principal.tenant_id)):
            f_ids = [fid for fid in json.loads(inc.finding_ids_json) if fid in visible_ids]
            if not f_ids:
                continue
            incidents_out.append(
                {
                    "id": inc.id,
                    "title": inc.title,
                    "attributed_actor": inc.attributed_actor,
                    "finding_ids": f_ids,
                    "mitre_chain": json.loads(inc.mitre_chain_json),
                    "severity": inc.severity,
                    "blast_radius_summary": inc.blast_radius_summary,
                }
            )

        # 4. CISA KEV & EPSS Reference Watchlist
        cves_out = [
            {
                "cve_id": c.cve_id,
                "cvss_base": c.cvss_base,
                "epss_score": c.epss_score,
                "in_cisa_kev": c.in_cisa_kev,
                "kev_due_date": c.kev_due_date,
                "affected_product": c.affected_product,
                "summary": c.summary,
            }
            for c in db.scalars(select(CveIntel).order_by(CveIntel.epss_score.desc()))
        ]

        return {
            "tenant_id": principal.tenant_id,
            "correlated_incidents": incidents_out,
            "adversary_exposures": actors_out,
            "mitre_heatmap": mitre_heatmap,
            "kev_epss_watchlist": cves_out,
        }

    return router
