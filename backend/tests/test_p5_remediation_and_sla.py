from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_master_taxonomy_l1_l5_hierarchy():
    with TestClient(app) as client:
        res = client.get("/api/v1/taxonomy/hierarchy")
        assert res.status_code == 200
        body = res.json()
        assert body["scope_metrics"]["application_modules_l1"] == 20
        assert body["scope_metrics"]["submodules_l2"] == 117
        assert len(body["hierarchy"]) >= 6


def test_playbook_sod_publish_sla_sweep_leaver_and_ticket_sync():
    with TestClient(app) as client:
        soc = _login(client, "usr-apex-soc")
        ciso = _login(client, "usr-apex-ciso")
        admin = _login(client, "usr-apex-admin")

        # 1. Remediation overview enforces tenant isolation & blocks Platform Admin
        assert client.get("/api/v1/remediation/overview", headers=admin).status_code == 403
        overview = client.get("/api/v1/remediation/overview", headers=soc).json()
        assert all(p["id"] != "rem-deccan-901" for p in overview["plans"])

        # 2. Playbook publish enforces BR-04 SoD (SOC authored pb-apex-iam-mfa; CISO publishes)
        soc_pub = client.post("/api/v1/remediation/playbooks/pb-apex-iam-mfa/publish", headers=soc)
        assert soc_pub.status_code == 403
        ciso_pub = client.post("/api/v1/remediation/playbooks/pb-apex-iam-mfa/publish", headers=ciso)
        assert ciso_pub.status_code == 200
        assert ciso_pub.json()["status"] == "PUBLISHED"

        # 3. Progressive SLA sweep triggers BREACH, 80_PCT_WARNING, and UNOWNED_4H idempotently
        sweep1 = client.post("/api/v1/remediation/sla-sweep", headers=soc).json()
        levels = {item["level"] for item in sweep1["new_escalations"]}
        assert {"BREACH", "80_PCT_WARNING", "UNOWNED_4H"}.issubset(levels)

        sweep2 = client.post("/api/v1/remediation/sla-sweep", headers=soc).json()
        assert sweep2["new_escalations"] == []  # Idempotent on repeat sweep

        # 4. Departed employee owner reassignment (usr-apex-leaver -> usr-apex-cloud)
        leaver = client.post(
            "/api/v1/remediation/leaver-reassignment",
            json={"departed_user_id": "usr-apex-leaver", "fallback_user_id": "usr-apex-cloud"},
            headers=ciso,
        )
        assert leaver.status_code == 200
        assert "rem-apex-004" in leaver.json()["reassigned_plans"]

        # 5. Bi-directional ServiceNow / Slack write-back + unbroken SHA-256 audit chain
        sync = client.post(
            "/api/v1/remediation/plans/rem-apex-002/sync-ticket",
            json={"provider": "servicenow"},
            headers=soc,
        )
        assert sync.status_code == 200
        assert sync.json()["external_key"].startswith("SNOW-INC-")

        assert client.post("/api/v1/audit/verify", headers=ciso).json()["valid"] is True
