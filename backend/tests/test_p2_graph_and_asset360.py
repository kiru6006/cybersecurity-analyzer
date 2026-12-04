from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_finding_blast_radius_subgraph_and_owner_traversal():
    with TestClient(app) as client:
        ciso = _login(client, "usr-apex-ciso")
        graph = client.get("/api/v1/findings/fnd-apex-004/graph", params={"max_hops": 3}, headers=ciso)
        assert graph.status_code == 200
        body = graph.json()
        node_ids = {n["id"] for n in body["nodes"]}
        assert "node-asset-ast-edge-vpn-gw01" in node_ids
        assert "node-team-edge-infra" in node_ids
        assert len(body["owner_paths"]) >= 1
        assert len(body["blast_radius_services"]) >= 1


def test_asset_360_and_unowned_inventory_filter():
    with TestClient(app) as client:
        soc = _login(client, "usr-apex-soc")
        unowned_assets = client.get("/api/v1/assets", params={"unowned_only": True}, headers=soc).json()
        assert [a["id"] for a in unowned_assets] == ["ast-shadow-llm-proxy"]

        asset360 = client.get("/api/v1/assets/ast-pay-s3-settlement", headers=soc)
        assert asset360.status_code == 200
        data = asset360.json()
        assert data["owner_team_name"] == "Payments Cloud Platform"
        assert data["findings"][0]["id"] == "fnd-apex-001"
        assert "DPDP-Sec8(5)" in data["compliance_controls"]
        assert "UPI Settlement Engine" in data["subgraph"]["blast_radius_services"]


def test_weak_links_and_cross_tenant_graph_isolation():
    with TestClient(app) as client:
        apex_ciso = _login(client, "usr-apex-ciso")
        overview = client.get("/api/v1/graph/overview", headers=apex_ciso).json()
        assert all(not n["id"].endswith("deccan-loan-db") for n in overview["nodes"])
        assert len(overview["weak_links"]) >= 4
        # Perimeter VPN gateway routes to NetBanking + RTGS -> top choke point
        assert overview["weak_links"][0]["asset_id"] == "ast-edge-vpn-gw01"
        assert overview["weak_links"][0]["collapsed_attack_paths"] >= 2

        # Cross-tenant Asset 360 probe returns 404 + logs SECURITY_DENY
        probe = client.get("/api/v1/assets/ast-deccan-loan-db", headers=apex_ciso)
        assert probe.status_code == 404

        audit = client.get("/api/v1/audit/events", headers=apex_ciso).json()
        assert audit[0]["outcome"] == "SECURITY_DENY"
        assert audit[0]["detail"]["cross_tenant_blocked"] is True

        # Platform Admin blocked from Knowledge Graph & Asset 360
        admin = _login(client, "usr-apex-admin")
        assert client.get("/api/v1/graph/overview", headers=admin).status_code == 403
        assert client.get("/api/v1/assets", headers=admin).status_code == 403
