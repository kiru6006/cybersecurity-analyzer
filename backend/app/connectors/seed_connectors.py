from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.connectors.models import AssetScanRecord, ConnectorConfig
from app.core.taxonomy import ScanCategory
from app.findings.models import Asset
from app.graph.models import GraphEdge, GraphNode


def seed_connectors_and_blindspots(db: Session) -> None:
    now = datetime.now(UTC)
    apex = "tenant-apex-bank"
    deccan = "tenant-deccan-fin"

    # Explicit unscanned blind-spot asset in Apex Bank (4.md §6: unscanned assets are explicit blind spots)
    db.add(
        Asset(
            id="ast-upi-recon-worker",
            tenant_id=apex,
            name="upi-batch-reconcile-k8s-node",
            asset_type="kubernetes_node",
            business_service="UPI Settlement Engine",
            business_unit_id="bu-payments",
            owner_team_id="team-payments-cloud",
            owner_resolution_source="aws_tag:owner_team=team-payments-cloud",
            environment="production",
            internet_exposed=False,
            data_classification="payment_pii",
        )
    )
    db.add(
        GraphNode(
            id="node-asset-ast-upi-recon-worker",
            tenant_id=apex,
            node_type="asset",
            ref_id="ast-upi-recon-worker",
            label="upi-batch-reconcile-k8s-node",
            criticality="high",
            metadata_json='{"blind_spot": true}',
        )
    )
    db.add(
        GraphEdge(
            id="edg-apex-blindspot-owner",
            tenant_id=apex,
            source_id="node-asset-ast-upi-recon-worker",
            target_id="node-team-payments-cloud",
            edge_type="OWNED_BY",
            provenance_source="aws_tag:owner_team",
            confidence=1.0,
        )
    )

    db.add_all(
        [
            ConnectorConfig(
                id="conn-apex-wazuh",
                tenant_id=apex,
                connector_key="wazuh",
                display_name="Wazuh XDR / Endpoint Telemetry",
                mode="webhook",
                scan_category=ScanCategory.ENDPOINT_MONITORING,
                ocsf_class_uid=2004,
                webhook_secret="whsec_apex_wazuh_dev_hmac_secret",
                status="HEALTHY",
                ingested_total=2,
                last_sync_at=now,
            ),
            ConnectorConfig(
                id="conn-apex-trivy",
                tenant_id=apex,
                connector_key="trivy",
                display_name="Trivy Container & SBOM SCA",
                mode="ci_import",
                scan_category=ScanCategory.SCA,
                ocsf_class_uid=2002,
                webhook_secret="whsec_apex_trivy_dev_hmac_secret",
                status="HEALTHY",
                ingested_total=1,
                last_sync_at=now,
            ),
            ConnectorConfig(
                id="conn-apex-prowler",
                tenant_id=apex,
                connector_key="prowler",
                display_name="Prowler AWS Cloud Posture (CSPM)",
                mode="scheduled_api",
                scan_category=ScanCategory.CSPM,
                ocsf_class_uid=2003,
                webhook_secret="whsec_apex_prowler_dev_hmac_secret",
                status="HEALTHY",
                ingested_total=1,
                last_sync_at=now,
            ),
            ConnectorConfig(
                id="conn-deccan-prowler",
                tenant_id=deccan,
                connector_key="prowler",
                display_name="Deccan Prowler CSPM",
                mode="scheduled_api",
                scan_category=ScanCategory.CSPM,
                ocsf_class_uid=2003,
                webhook_secret="whsec_deccan_prowler_dev_hmac_secret",
                status="HEALTHY",
                ingested_total=1,
                last_sync_at=now,
            ),
        ]
    )

    # Record historical scans for the 5 initially seeded Apex assets, leaving ast-upi-recon-worker unscanned (5/6 = 83.3% scan coverage)
    for asset_id, conn_key in [
        ("ast-pay-s3-settlement", "prowler"),
        ("ast-netbank-api", "trivy"),
        ("ast-pay-ops-identity", "wazuh"),
        ("ast-edge-vpn-gw01", "wazuh"),
        ("ast-shadow-llm-proxy", "prowler"),
    ]:
        db.add(AssetScanRecord(tenant_id=apex, asset_id=asset_id, connector_key=conn_key, scanned_at=now))

    db.add(AssetScanRecord(tenant_id=deccan, asset_id="ast-deccan-loan-db", connector_key="prowler", scanned_at=now))
    db.commit()
