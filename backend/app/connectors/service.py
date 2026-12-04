import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import append_audit_event
from app.connectors.models import AssetScanRecord, ConnectorConfig, SyncError
from app.core.taxonomy import (
    BusinessImpact,
    IssueType,
    LifecycleStage,
    ScanCategory,
    SecurityDomain,
    Surface,
    ThreatOrigin,
)
from app.findings.models import Asset, Finding
from app.graph.models import GraphEdge, GraphNode
from app.risk.engine import RiskInputs, evaluate_contextual_risk
from app.tenancy.models import BusinessUnit, Team
from app.threat_intel.models import CveIntel


class NormalizationError(ValueError):
    pass


@dataclass
class NormalizedFindingCandidate:
    asset_id: str
    rule_id: str
    location_key: str
    title: str
    primary_domain: str
    secondary_domains: list[str]
    surfaces: list[str]
    threat_origin: str
    mitre_techniques: list[str]
    issue_type: str
    business_impact: str
    scan_category: str
    ocsf_class_uid: int
    source_scanner: str
    risk_score: int
    root_cause: str
    recommended_fix: str
    evidence_excerpt: str
    compliance_controls: list[str]


SEVERITY_TO_IMPACT_SCORE: dict[str, tuple[str, int]] = {
    "CRITICAL": (BusinessImpact.CRITICAL, 93),
    "HIGH": (BusinessImpact.HIGH, 82),
    "MEDIUM": (BusinessImpact.MEDIUM, 56),
    "LOW": (BusinessImpact.LOW, 28),
}


def compute_dedup_fingerprint(tenant_id: str, asset_id: str, rule_id: str, location_key: str) -> str:
    raw = f"{tenant_id}|{asset_id}|{rule_id}|{location_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def parse_connector_payload(connector_key: str, payload: dict[str, Any]) -> NormalizedFindingCandidate:
    if connector_key == "wazuh":
        agent = payload.get("agent") or {}
        rule = payload.get("rule") or {}
        asset_id = payload.get("asset_id") or agent.get("asset_id")
        rule_id = str(rule.get("id") or "")
        desc = rule.get("description")
        if not asset_id or not rule_id or not desc:
            raise NormalizationError("Wazuh payload requires asset_id, rule.id, and rule.description")
        level = int(rule.get("level", 8))
        if level >= 12:
            impact, score = BusinessImpact.CRITICAL, 92
        elif level >= 9:
            impact, score = BusinessImpact.HIGH, 80
        elif level >= 6:
            impact, score = BusinessImpact.MEDIUM, 55
        else:
            impact, score = BusinessImpact.LOW, 28
        mitre_ids = (rule.get("mitre") or {}).get("id") or ["T1059"]
        return NormalizedFindingCandidate(
            asset_id=asset_id,
            rule_id=f"wazuh-{rule_id}",
            location_key=str(agent.get("name") or asset_id),
            title=str(desc),
            primary_domain=SecurityDomain.ENDPOINT,
            secondary_domains=[SecurityDomain.SECOPS],
            surfaces=[Surface.ENDPOINT],
            threat_origin=ThreatOrigin.EXTERNAL,
            mitre_techniques=[str(m) for m in mitre_ids],
            issue_type=IssueType.SECURITY_ALERT,
            business_impact=impact,
            scan_category=ScanCategory.ENDPOINT_MONITORING,
            ocsf_class_uid=2004,
            source_scanner="Wazuh Agent Webhook",
            risk_score=score,
            root_cause=f"Wazuh rule {rule_id} (level {level}) triggered on endpoint telemetry.",
            recommended_fix="Isolate affected process tree, validate binary hash against allowlist, and rotate local session credentials.",
            evidence_excerpt=str(payload.get("full_log") or f"Wazuh rule {rule_id}: {desc}")[:400],
            compliance_controls=["CERT-In-6h", "NIST-CSF-DE.AE-02"],
        )

    if connector_key == "trivy":
        asset_id = payload.get("asset_id")
        vuln_id = payload.get("VulnerabilityID")
        pkg_name = payload.get("PkgName")
        if not asset_id or not vuln_id or not pkg_name:
            raise NormalizationError("Trivy payload requires asset_id, VulnerabilityID, and PkgName")
        sev = str(payload.get("Severity") or "HIGH").upper()
        impact, score = SEVERITY_TO_IMPACT_SCORE.get(sev, (BusinessImpact.HIGH, 82))
        installed = payload.get("InstalledVersion") or "unknown"
        fixed = payload.get("FixedVersion") or "latest-patched"
        target = str(payload.get("Target") or pkg_name)
        return NormalizedFindingCandidate(
            asset_id=asset_id,
            rule_id=str(vuln_id),
            location_key=f"{target}:{pkg_name}",
            title=str(payload.get("Title") or f"{vuln_id} in {pkg_name} ({installed})"),
            primary_domain=SecurityDomain.SUPPLY_CHAIN,
            secondary_domains=[SecurityDomain.CONTAINER_K8S, SecurityDomain.APPSEC],
            surfaces=[Surface.CONTAINER, Surface.SUPPLY_CHAIN],
            threat_origin=ThreatOrigin.SOFTWARE_WEAKNESS,
            mitre_techniques=["T1190"],
            issue_type=IssueType.VULNERABILITY,
            business_impact=impact,
            scan_category=ScanCategory.SCA,
            ocsf_class_uid=2002,
            source_scanner="Trivy SCA/Container",
            risk_score=score,
            root_cause=f"Vulnerable package {pkg_name}@{installed} detected in {target}.",
            recommended_fix=f"Upgrade {pkg_name} to {fixed}, rebuild container image, and re-verify SBOM.",
            evidence_excerpt=f"{vuln_id} pkg={pkg_name}@{installed} fixed={fixed} target={target}",
            compliance_controls=["OWASP-2025-A03", "RBI-AppSec-3.1"],
        )

    if connector_key == "prowler":
        asset_id = payload.get("asset_id")
        check_id = payload.get("CheckID")
        check_title = payload.get("CheckTitle")
        resource_id = payload.get("ResourceId")
        if not asset_id or not check_id or not check_title or not resource_id:
            raise NormalizationError("Prowler payload requires asset_id, CheckID, CheckTitle, and ResourceId")
        sev = str(payload.get("Severity") or "HIGH").upper()
        impact, score = SEVERITY_TO_IMPACT_SCORE.get(sev, (BusinessImpact.HIGH, 84))
        controls = [str(c) for c in (payload.get("Compliance") or ["CIS-AWS-2.1", "DPDP-Sec8(5)"])]
        return NormalizedFindingCandidate(
            asset_id=asset_id,
            rule_id=str(check_id),
            location_key=str(resource_id),
            title=str(check_title),
            primary_domain=SecurityDomain.CLOUD,
            secondary_domains=[SecurityDomain.GRC],
            surfaces=[Surface.CLOUD],
            threat_origin=ThreatOrigin.CONFIG_FAILURE,
            mitre_techniques=["T1530"],
            issue_type=IssueType.MISCONFIGURATION,
            business_impact=impact,
            scan_category=ScanCategory.CSPM,
            ocsf_class_uid=2003,
            source_scanner="Prowler CSPM",
            risk_score=score,
            root_cause=f"Cloud posture check {check_id} failed on resource {resource_id}.",
            recommended_fix=str(payload.get("Remediation") or f"Remediate {check_id} via Terraform IaC PR and enforce OPA policy gate."),
            evidence_excerpt=f"check={check_id} resource={resource_id} status={payload.get('Status', 'FAIL')}",
            compliance_controls=controls,
        )

    raise NormalizationError(f"Unsupported connector '{connector_key}'")


def ingest_connector_event(
    db: Session,
    *,
    tenant_id: str,
    connector_key: str,
    payload: dict[str, Any],
    actor_id: str,
    actor_role: str,
) -> dict[str, Any]:
    raw_str = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    payload_hash = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)

    cfg = db.scalar(
        select(ConnectorConfig).where(
            ConnectorConfig.tenant_id == tenant_id,
            ConnectorConfig.connector_key == connector_key,
        )
    )

    try:
        candidate = parse_connector_payload(connector_key, payload)
        asset = db.get(Asset, candidate.asset_id)
        if asset is None or asset.tenant_id != tenant_id:
            raise NormalizationError(f"Unknown tenant asset_id '{candidate.asset_id}'")
    except NormalizationError as exc:
        dlq = SyncError(
            tenant_id=tenant_id,
            connector_key=connector_key,
            error_reason=str(exc),
            payload_sha256=payload_hash,
            raw_excerpt=raw_str[:500],
        )
        db.add(dlq)
        if cfg:
            cfg.error_total += 1
            cfg.status = "DEGRADED"
        db.commit()
        db.refresh(dlq)
        append_audit_event(
            db,
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_role=actor_role,
            action="ingest.dlq_routed",
            resource_type="sync_error",
            resource_id=dlq.id,
            outcome="DLQ",
            detail={"connector": connector_key, "reason": str(exc)},
        )
        return {"status": "dlq", "dlq_id": dlq.id, "reason": str(exc)}

    # Record asset scan coverage
    db.add(AssetScanRecord(tenant_id=tenant_id, asset_id=asset.id, connector_key=connector_key, scanned_at=now))

    fp = compute_dedup_fingerprint(tenant_id, asset.id, candidate.rule_id, candidate.location_key)
    existing = db.scalar(
        select(Finding).where(Finding.tenant_id == tenant_id, Finding.fingerprint == fp)
    )

    citation_entry = {
        "id": f"ev-{connector_key}-{payload_hash[:8]}",
        "source": candidate.source_scanner,
        "sha256": payload_hash,
        "excerpt": candidate.evidence_excerpt,
    }

    if existing is not None:
        existing.occurrence_count += 1
        existing.last_seen_at = now
        citations = json.loads(existing.evidence_citations_json)
        citations.append(citation_entry)
        existing.evidence_citations_json = json.dumps(citations)

        disposition = "deduplicated"
        if existing.lifecycle_stage == LifecycleStage.CLOSED:
            existing.lifecycle_stage = LifecycleStage.REOPENED
            existing.verified_rescan = False
            disposition = "reopened"

        if cfg:
            cfg.deduped_total += 1
            cfg.last_sync_at = now
            cfg.status = "HEALTHY"
        db.commit()

        append_audit_event(
            db,
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_role=actor_role,
            action=f"ingest.{disposition}",
            resource_type="finding",
            resource_id=existing.id,
            outcome="ALLOW",
            detail={"connector": connector_key, "occurrence_count": existing.occurrence_count},
        )
        return {
            "status": disposition,
            "finding_id": existing.id,
            "fingerprint": fp,
            "occurrence_count": existing.occurrence_count,
        }

    # Resolve deterministic ownership from Asset -> Team graph (BR-01) & 7-factor KEV/EPSS risk (DOC-10)
    team = db.get(Team, asset.owner_team_id) if asset.owner_team_id else None
    bu = db.get(BusinessUnit, asset.business_unit_id)
    cve = db.get(CveIntel, candidate.rule_id.upper()) if candidate.rule_id.upper().startswith("CVE-") else None
    scored = evaluate_contextual_risk(
        RiskInputs(
            cvss_base=cve.cvss_base if cve else (9.0 if candidate.business_impact == BusinessImpact.CRITICAL else 7.2),
            epss_score=cve.epss_score if cve else 0.45,
            in_cisa_kev=bool(cve and cve.in_cisa_kev),
            internet_exposed=asset.internet_exposed,
            criticality_tier=bu.criticality_tier if bu else "tier_1",
            data_classification=asset.data_classification,
            has_compensating_control=False,
            reachable_services_count=1,
            issue_type=candidate.issue_type,
        )
    )
    responsible_label = team.name if team else "UNOWNED (Escalated to Domain Lead)"
    new_id = f"fnd-{connector_key[:3]}-{uuid.uuid4().hex[:6]}"
    sla_hours = 24 if scored["band"] == BusinessImpact.CRITICAL else 168

    finding = Finding(
        id=new_id,
        tenant_id=tenant_id,
        title=candidate.title,
        asset_id=asset.id,
        primary_domain=candidate.primary_domain,
        secondary_domains_json=json.dumps(candidate.secondary_domains),
        surfaces_json=json.dumps(candidate.surfaces),
        threat_origin=candidate.threat_origin,
        mitre_techniques_json=json.dumps(candidate.mitre_techniques),
        issue_type=candidate.issue_type,
        business_impact=scored["band"],
        raci_json=json.dumps(
            {
                "responsible": responsible_label,
                "accountable": f"{candidate.primary_domain.upper()} Lead",
                "consulted": "SOC L2",
                "informed": "CISO",
            }
        ),
        scan_category=candidate.scan_category,
        lifecycle_stage=LifecycleStage.ASSIGNED if team else LifecycleStage.NEW,
        owner_team_id=asset.owner_team_id,
        risk_score=scored["score"],
        risk_confidence=scored["confidence"],
        sla_hours_remaining=sla_hours,
        source_scanner=candidate.source_scanner,
        ocsf_class_uid=candidate.ocsf_class_uid,
        root_cause=candidate.root_cause,
        recommended_fix=candidate.recommended_fix,
        ownership_graph_path_json=json.dumps(
            [
                f"Finding:{new_id}",
                f"AFFECTS -> Asset:{asset.name}",
                f"OWNED_BY -> {responsible_label} ({asset.owner_resolution_source})",
            ]
        ),
        evidence_citations_json=json.dumps([citation_entry]),
        compliance_controls_json=json.dumps(candidate.compliance_controls),
        verified_rescan=False,
        fingerprint=fp,
        occurrence_count=1,
        last_seen_at=now,
    )
    db.add(finding)

    # Link into Property Graph (ADR-002)
    f_node_id = f"node-finding-{new_id}"
    db.add(
        GraphNode(
            id=f_node_id,
            tenant_id=tenant_id,
            node_type="finding",
            ref_id=new_id,
            label=f"{candidate.title[:32]} ({finding.risk_score})",
            criticality=candidate.business_impact,
            metadata_json=json.dumps({"domain": candidate.primary_domain}),
        )
    )
    db.add(
        GraphEdge(
            id=f"edg-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            source_id=f_node_id,
            target_id=f"node-asset-{asset.id}",
            edge_type="AFFECTS",
            provenance_source=connector_key,
            evidence_id=citation_entry["id"],
            confidence=0.95,
        )
    )

    if cfg:
        cfg.ingested_total += 1
        cfg.last_sync_at = now
        cfg.status = "HEALTHY"
    db.commit()

    append_audit_event(
        db,
        tenant_id=tenant_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action="ingest.created",
        resource_type="finding",
        resource_id=new_id,
        outcome="ALLOW",
        detail={"connector": connector_key, "ocsf_class_uid": candidate.ocsf_class_uid},
    )
    return {
        "status": "created",
        "finding_id": new_id,
        "fingerprint": fp,
        "occurrence_count": 1,
    }
