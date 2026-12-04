import json
from collections import deque
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.findings.models import Asset, Finding
from app.graph.models import GraphEdge, GraphNode


class GraphRepository(Protocol):
    def traverse_subgraph(self, tenant_id: str, root_id: str, max_hops: int = 3) -> dict: ...
    def compute_weak_links(self, tenant_id: str) -> list[dict]: ...


def _serialize_node(n: GraphNode) -> dict:
    return {
        "id": n.id,
        "node_type": n.node_type,
        "ref_id": n.ref_id,
        "label": n.label,
        "criticality": n.criticality,
        "metadata": json.loads(n.metadata_json),
    }


def _serialize_edge(e: GraphEdge) -> dict:
    return {
        "id": e.id,
        "source_id": e.source_id,
        "target_id": e.target_id,
        "edge_type": e.edge_type,
        "provenance_source": e.provenance_source,
        "evidence_id": e.evidence_id,
        "confidence": e.confidence,
    }


class SqlGraphRepository:
    """PostgreSQL/SQLAlchemy property-graph adapter (ADR-002).
    shortcut: in-session BFS over tenant-filtered edges; swap to Neo4j adapter if 4-hop P95 > 200ms at >50k nodes.
    """

    def __init__(self, db: Session) -> None:
        self.db = db

    def _load_tenant_graph(self, tenant_id: str) -> tuple[dict[str, GraphNode], list[GraphEdge]]:
        nodes = {
            n.id: n
            for n in self.db.scalars(select(GraphNode).where(GraphNode.tenant_id == tenant_id))
        }
        edges = list(self.db.scalars(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id)))
        return nodes, edges

    def traverse_subgraph(self, tenant_id: str, root_id: str, max_hops: int = 3) -> dict:
        max_hops = max(1, min(max_hops, 5))
        nodes, edges = self._load_tenant_graph(tenant_id)
        if root_id not in nodes:
            return {
                "root_id": root_id,
                "max_hops": max_hops,
                "nodes": [],
                "edges": [],
                "owner_paths": [],
                "blast_radius_services": [],
            }

        visited_nodes: dict[str, int] = {root_id: 0}
        visited_edges: dict[str, GraphEdge] = {}
        parent_path: dict[str, list[str]] = {root_id: [nodes[root_id].label]}
        queue: deque[tuple[str, int]] = deque([(root_id, 0)])

        while queue:
            curr_id, depth = queue.popleft()
            if depth >= max_hops:
                continue
            for edge in edges:
                neighbor_id: str | None = None
                step_desc = ""
                if edge.source_id == curr_id and edge.target_id in nodes:
                    neighbor_id = edge.target_id
                    step_desc = f"{edge.edge_type} -> {nodes[neighbor_id].label}"
                elif edge.target_id == curr_id and edge.source_id in nodes:
                    neighbor_id = edge.source_id
                    step_desc = f"<- {edge.edge_type} {nodes[neighbor_id].label}"

                if neighbor_id is None:
                    continue
                visited_edges[edge.id] = edge
                if neighbor_id not in visited_nodes:
                    visited_nodes[neighbor_id] = depth + 1
                    parent_path[neighbor_id] = [*parent_path[curr_id], step_desc]
                    queue.append((neighbor_id, depth + 1))

        owner_paths = [
            " ".join([parent_path[nid][0], *parent_path[nid][1:]])
            for nid in visited_nodes
            if nodes[nid].node_type == "team"
        ]
        blast_services = sorted(
            {
                nodes[nid].label
                for nid in visited_nodes
                if nodes[nid].node_type == "service"
            }
        )

        return {
            "root_id": root_id,
            "max_hops": max_hops,
            "nodes": [_serialize_node(nodes[nid]) for nid in visited_nodes],
            "edges": [_serialize_edge(e) for e in visited_edges.values()],
            "owner_paths": owner_paths,
            "blast_radius_services": blast_services,
        }

    def compute_weak_links(self, tenant_id: str) -> list[dict]:
        nodes, edges = self._load_tenant_graph(tenant_id)
        assets = {
            a.id: a
            for a in self.db.scalars(select(Asset).where(Asset.tenant_id == tenant_id))
        }
        open_findings = [
            f
            for f in self.db.scalars(select(Finding).where(Finding.tenant_id == tenant_id))
            if f.lifecycle_stage != "closed"
        ]

        findings_by_asset: dict[str, list[Finding]] = {}
        for f in open_findings:
            findings_by_asset.setdefault(f.asset_id, []).append(f)

        out_adj: dict[str, list[GraphEdge]] = {}
        for e in edges:
            out_adj.setdefault(e.source_id, []).append(e)

        weak_links: list[dict] = []
        for asset_id, asset in assets.items():
            node_id = f"node-asset-{asset_id}"
            if node_id not in nodes:
                continue
            linked_findings = findings_by_asset.get(asset_id, [])
            if not linked_findings:
                continue

            # Count reachable downstream assets + tier-0/1 services via lateral/dependency edges
            reachable_services: set[str] = set()
            attack_paths = 0
            q: deque[tuple[str, int]] = deque([(node_id, 0)])
            seen = {node_id}
            while q:
                curr, depth = q.popleft()
                if depth >= 3:
                    continue
                for e in out_adj.get(curr, []):
                    if e.edge_type in {"OWNED_BY", "MITIGATED_BY"}:
                        continue
                    nxt = e.target_id
                    if nxt in nodes and nodes[nxt].node_type == "service":
                        reachable_services.add(nodes[nxt].label)
                        attack_paths += 1
                    if nxt in nodes and nxt not in seen:
                        seen.add(nxt)
                        q.append((nxt, depth + 1))

            collapsed_paths = max(attack_paths, len(linked_findings))
            max_risk = max(f.risk_score for f in linked_findings)
            weak_links.append(
                {
                    "asset_id": asset.id,
                    "asset_name": asset.name,
                    "business_service": asset.business_service,
                    "internet_exposed": asset.internet_exposed,
                    "open_findings_count": len(linked_findings),
                    "max_risk_score": max_risk,
                    "collapsed_attack_paths": collapsed_paths,
                    "impacted_services": sorted(reachable_services) or [asset.business_service],
                    "headline": f"Remediate {asset.name} -> collapses {collapsed_paths} exposure path(s)",
                }
            )

        weak_links.sort(
            key=lambda item: (item["collapsed_attack_paths"], item["max_risk_score"]),
            reverse=True,
        )
        return weak_links
