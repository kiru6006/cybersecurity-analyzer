from sqlalchemy import Boolean, Float, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class CveIntel(Base):
    __tablename__ = "cve_intel"

    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    cvss_base: Mapped[float] = mapped_column(Float, nullable=False)
    epss_score: Mapped[float] = mapped_column(Float, nullable=False)
    in_cisa_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_due_date: Mapped[str | None] = mapped_column(String(24), nullable=True)
    affected_product: Mapped[str] = mapped_column(String(120), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)


class ThreatActorCampaign(Base):
    __tablename__ = "threat_actor_campaigns"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    actor_name: Mapped[str] = mapped_column(String(120), nullable=False)
    origin_profile: Mapped[str] = mapped_column(String(80), nullable=False)
    target_sectors_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    mitre_techniques_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    active_campaign: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)


class CorrelatedIncident(Base):
    __tablename__ = "correlated_incidents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    attributed_actor: Mapped[str] = mapped_column(String(120), nullable=False)
    finding_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    mitre_chain_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="critical")
    blast_radius_summary: Mapped[str] = mapped_column(Text, nullable=False)
