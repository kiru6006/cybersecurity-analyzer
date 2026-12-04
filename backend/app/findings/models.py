from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False)
    business_service: Mapped[str] = mapped_column(String(120), nullable=False)
    business_unit_id: Mapped[str] = mapped_column(String(64), nullable=False)
    owner_team_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    owner_resolution_source: Mapped[str] = mapped_column(String(64), nullable=False)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="production")
    internet_exposed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    data_classification: Mapped[str] = mapped_column(String(48), nullable=False, default="confidential")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)

    # 9 Mandatory Category Axes (DOC-03 / 3.md)
    primary_domain: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    secondary_domains_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    surfaces_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    threat_origin: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    mitre_techniques_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    issue_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    business_impact: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    raci_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    scan_category: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    lifecycle_stage: Mapped[str] = mapped_column(String(32), index=True, nullable=False)

    # Contextual Risk & Ownership Graph Provenance
    owner_team_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    risk_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.92)
    sla_hours_remaining: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    source_scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, nullable=False, default=2003)

    # Evidence, Root Cause, Remediation & Verification Gate (BR-02)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_fix: Mapped[str] = mapped_column(Text, nullable=False)
    ownership_graph_path_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    evidence_citations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    compliance_controls_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    verified_rescan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    fingerprint: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action_summary: Mapped[str] = mapped_column(String(240), nullable=False)
    rollback_plan: Mapped[str] = mapped_column(Text, nullable=False)
    disruptive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    requester_id: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING")
    approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
