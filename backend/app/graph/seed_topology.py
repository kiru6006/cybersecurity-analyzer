import json

from sqlalchemy.orm import Session

from app.graph.models import GraphEdge, GraphNode


def seed_graph_topology(db: Session) -> None:
    apex = "tenant-apex-bank"
    deccan = "tenant-deccan-fin"

    nodes = [
        # Apex Bank Findings
        GraphNode(id="node-finding-fnd-apex-001", tenant_id=apex, node_type="finding", ref_id="fnd-apex-001", label="Public UPI Settlement Bucket (95)", criticality="critical", metadata_json=json.dumps({"domain": "cloud"})),
        GraphNode(id="node-finding-fnd-apex-002", tenant_id=apex, node_type="finding", ref_id="fnd-apex-002", label="NetBanking Auth KEV RCE (92)", criticality="critical", metadata_json=json.dumps({"domain": "supply_chain"})),
        GraphNode(id="node-finding-fnd-apex-003", tenant_id=apex, node_type="finding", ref_id="fnd-apex-003", label="RTGS MFA Fatigue Session (94)", criticality="critical", metadata_json=json.dumps({"domain": "iam"})),
        GraphNode(id="node-finding-fnd-apex-004", tenant_id=apex, node_type="finding", ref_id="fnd-apex-004", label="Perimeter VPN Pre-Auth RCE (86)", criticality="high", metadata_json=json.dumps({"domain": "infra"})),
        GraphNode(id="node-finding-fnd-apex-005", tenant_id=apex, node_type="finding", ref_id="fnd-apex-005", label="Unregistered LLM KYC Leak (84)", criticality="high", metadata_json=json.dumps({"domain": "ai_llm"})),
        # Apex Bank Assets
        GraphNode(id="node-asset-ast-pay-s3-settlement", tenant_id=apex, node_type="asset", ref_id="ast-pay-s3-settlement", label="prod-upi-settlement-archive-s3", criticality="critical", metadata_json=json.dumps({"internet_exposed": True})),
        GraphNode(id="node-asset-ast-netbank-api", tenant_id=apex, node_type="asset", ref_id="ast-netbank-api", label="retail-netbanking-auth-service", criticality="critical", metadata_json=json.dumps({"internet_exposed": True})),
        GraphNode(id="node-asset-ast-pay-ops-identity", tenant_id=apex, node_type="asset", ref_id="ast-pay-ops-identity", label="svc-rtgs-reconcile@apexbank.in", criticality="critical", metadata_json=json.dumps({"internet_exposed": True})),
        GraphNode(id="node-asset-ast-edge-vpn-gw01", tenant_id=apex, node_type="asset", ref_id="ast-edge-vpn-gw01", label="mum-dmz-vpn-gw-01", criticality="high", metadata_json=json.dumps({"internet_exposed": True})),
        GraphNode(id="node-asset-ast-shadow-llm-proxy", tenant_id=apex, node_type="asset", ref_id="ast-shadow-llm-proxy", label="unregistered-rag-inference-vm", criticality="high", metadata_json=json.dumps({"internet_exposed": True})),
        # Apex Bank Business Services
        GraphNode(id="node-svc-upi", tenant_id=apex, node_type="service", ref_id="bu-payments", label="UPI Settlement Engine", criticality="critical", metadata_json=json.dumps({"tier": "tier_0"})),
        GraphNode(id="node-svc-netbank", tenant_id=apex, node_type="service", ref_id="bu-retail", label="Retail NetBanking", criticality="critical", metadata_json=json.dumps({"tier": "tier_0"})),
        GraphNode(id="node-svc-rtgs", tenant_id=apex, node_type="service", ref_id="bu-payments", label="RTGS Treasury Switch", criticality="critical", metadata_json=json.dumps({"tier": "tier_0"})),
        # Apex Bank Responsible Teams
        GraphNode(id="node-team-payments-cloud", tenant_id=apex, node_type="team", ref_id="team-payments-cloud", label="Payments Cloud Platform", criticality="high", metadata_json=json.dumps({"source": "aws_tag+cmdb"})),
        GraphNode(id="node-team-netbanking-app", tenant_id=apex, node_type="team", ref_id="team-netbanking-app", label="NetBanking Core Squad", criticality="high", metadata_json=json.dumps({"source": "CODEOWNERS"})),
        GraphNode(id="node-team-iam-ops", tenant_id=apex, node_type="team", ref_id="team-iam-ops", label="Enterprise IAM Operations", criticality="high", metadata_json=json.dumps({"source": "entra_id"})),
        GraphNode(id="node-team-edge-infra", tenant_id=apex, node_type="team", ref_id="team-edge-infra", label="Network & Perimeter Infra", criticality="high", metadata_json=json.dumps({"source": "cmdb"})),
        # Deccan FinCorp isolated tenant nodes
        GraphNode(id="node-finding-fnd-deccan-901", tenant_id=deccan, node_type="finding", ref_id="fnd-deccan-901", label="Deccan Loan DB TLS 1.1 (58)", criticality="medium"),
        GraphNode(id="node-asset-ast-deccan-loan-db", tenant_id=deccan, node_type="asset", ref_id="ast-deccan-loan-db", label="deccan-los-postgres-primary", criticality="high"),
        GraphNode(id="node-team-deccan-sec", tenant_id=deccan, node_type="team", ref_id="team-deccan-sec", label="Deccan Security Ops", criticality="medium"),
    ]

    edges = [
        # Finding -> Asset AFFECTS edges
        GraphEdge(id="edg-apex-01", tenant_id=apex, source_id="node-finding-fnd-apex-001", target_id="node-asset-ast-pay-s3-settlement", edge_type="AFFECTS", provenance_source="prowler", evidence_id="ev-prowler-9981", confidence=0.99),
        GraphEdge(id="edg-apex-02", tenant_id=apex, source_id="node-finding-fnd-apex-002", target_id="node-asset-ast-netbank-api", edge_type="AFFECTS", provenance_source="trivy", evidence_id="ev-trivy-4410", confidence=0.97),
        GraphEdge(id="edg-apex-03", tenant_id=apex, source_id="node-finding-fnd-apex-003", target_id="node-asset-ast-pay-ops-identity", edge_type="AFFECTS", provenance_source="wazuh+entra", evidence_id="ev-wazuh-7721", confidence=0.96),
        GraphEdge(id="edg-apex-04", tenant_id=apex, source_id="node-finding-fnd-apex-004", target_id="node-asset-ast-edge-vpn-gw01", edge_type="AFFECTS", provenance_source="wazuh", evidence_id="ev-vuln-3091", confidence=0.94),
        GraphEdge(id="edg-apex-05", tenant_id=apex, source_id="node-finding-fnd-apex-005", target_id="node-asset-ast-shadow-llm-proxy", edge_type="AFFECTS", provenance_source="garak", evidence_id="ev-garak-1104", confidence=0.90),
        # Lateral & dependency blast-radius edges (Weak-Link choke points)
        GraphEdge(id="edg-apex-06", tenant_id=apex, source_id="node-asset-ast-edge-vpn-gw01", target_id="node-asset-ast-netbank-api", edge_type="ROUTES_TO", provenance_source="vpc_flow_logs", confidence=0.95),
        GraphEdge(id="edg-apex-07", tenant_id=apex, source_id="node-asset-ast-edge-vpn-gw01", target_id="node-asset-ast-pay-ops-identity", edge_type="PERMITS_SESSION", provenance_source="vpn_radius", confidence=0.92),
        GraphEdge(id="edg-apex-08", tenant_id=apex, source_id="node-asset-ast-netbank-api", target_id="node-asset-ast-pay-s3-settlement", edge_type="READS_FROM", provenance_source="iam_policy_analyzer", confidence=0.98),
        GraphEdge(id="edg-apex-09", tenant_id=apex, source_id="node-asset-ast-pay-ops-identity", target_id="node-svc-rtgs", edge_type="PRIVILEGED_ON", provenance_source="entra_pim", confidence=0.99),
        GraphEdge(id="edg-apex-10", tenant_id=apex, source_id="node-asset-ast-pay-ops-identity", target_id="node-asset-ast-pay-s3-settlement", edge_type="HAS_ACCESS_TO", provenance_source="aws_iam", confidence=0.95),
        GraphEdge(id="edg-apex-11", tenant_id=apex, source_id="node-asset-ast-shadow-llm-proxy", target_id="node-svc-netbank", edge_type="INGESTS_DATA_FROM", provenance_source="egress_telemetry", confidence=0.88),
        # Asset -> Business Service SUPPORTS edges
        GraphEdge(id="edg-apex-12", tenant_id=apex, source_id="node-asset-ast-pay-s3-settlement", target_id="node-svc-upi", edge_type="SUPPORTS", provenance_source="cmdb", confidence=1.0),
        GraphEdge(id="edg-apex-13", tenant_id=apex, source_id="node-asset-ast-netbank-api", target_id="node-svc-netbank", edge_type="SUPPORTS", provenance_source="cmdb", confidence=1.0),
        # Deterministic Ownership Edges
        GraphEdge(id="edg-apex-14", tenant_id=apex, source_id="node-asset-ast-pay-s3-settlement", target_id="node-team-payments-cloud", edge_type="OWNED_BY", provenance_source="aws_tag:owner_team", confidence=1.0),
        GraphEdge(id="edg-apex-15", tenant_id=apex, source_id="node-asset-ast-netbank-api", target_id="node-team-netbanking-app", edge_type="OWNED_BY", provenance_source="github_codeowners", confidence=1.0),
        GraphEdge(id="edg-apex-16", tenant_id=apex, source_id="node-asset-ast-pay-ops-identity", target_id="node-team-iam-ops", edge_type="OWNED_BY", provenance_source="entra_group_map", confidence=0.98),
        GraphEdge(id="edg-apex-17", tenant_id=apex, source_id="node-asset-ast-edge-vpn-gw01", target_id="node-team-edge-infra", edge_type="OWNED_BY", provenance_source="cmdb:CI-88412", confidence=1.0),
        # Deccan isolated edges
        GraphEdge(id="edg-deccan-01", tenant_id=deccan, source_id="node-finding-fnd-deccan-901", target_id="node-asset-ast-deccan-loan-db", edge_type="AFFECTS", provenance_source="prowler", confidence=1.0),
        GraphEdge(id="edg-deccan-02", tenant_id=deccan, source_id="node-asset-ast-deccan-loan-db", target_id="node-team-deccan-sec", edge_type="OWNED_BY", provenance_source="cmdb", confidence=1.0),
    ]

    db.add_all(nodes)
    db.add_all(edges)
    db.commit()
