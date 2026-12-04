from sqlalchemy import Float, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class GraphNode(Base):
    __tablename__ = "graph_nodes"

    id: Mapped[str] = mapped_column(String(96), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    node_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    ref_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    label: Mapped[str] = mapped_column(String(180), nullable=False)
    criticality: Mapped[str] = mapped_column(String(24), nullable=False, default="high")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class GraphEdge(Base):
    __tablename__ = "graph_edges"

    id: Mapped[str] = mapped_column(String(96), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    source_id: Mapped[str] = mapped_column(String(96), index=True, nullable=False)
    target_id: Mapped[str] = mapped_column(String(96), index=True, nullable=False)
    edge_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    provenance_source: Mapped[str] = mapped_column(String(80), nullable=False)
    evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
