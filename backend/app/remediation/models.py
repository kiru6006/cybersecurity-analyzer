import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class Playbook(Base):
    __tablename__ = "playbooks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PUBLISHED")  # DRAFT | TESTED | PUBLISHED | RETIRED
    target_domain: Mapped[str] = mapped_column(String(48), nullable=False)
    target_issue_type: Mapped[str] = mapped_column(String(48), nullable=False)
    steps_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    rollback_instruction: Mapped[str] = mapped_column(Text, nullable=False)
    author_id: Mapped[str] = mapped_column(String(64), nullable=False)
    approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    executions_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    verified_success_rate: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)


class RemediationPlan(Base):
    __tablename__ = "remediation_plans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"rem-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    playbook_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    assigned_team_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    assigned_user_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="IN_PROGRESS")  # PLANNED | IN_PROGRESS | BLOCKED | COMPLETED
    blocker_reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    prevention_control: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SlaEscalation(Base):
    __tablename__ = "sla_escalations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"esc-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    level: Mapped[str] = mapped_column(String(32), nullable=False)  # BREACH | 80_PCT_WARNING | UNOWNED_4H | MANUAL
    escalated_to: Mapped[str] = mapped_column(String(160), nullable=False)
    reason: Mapped[str] = mapped_column(String(240), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExternalTicketSync(Base):
    __tablename__ = "external_tickets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"tkt-{uuid.uuid4().hex[:8]}")
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    remediation_plan_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # jira | servicenow | slack
    external_key: Mapped[str] = mapped_column(String(64), nullable=False)
    sync_status: Mapped[str] = mapped_column(String(32), nullable=False, default="SYNCED")
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
