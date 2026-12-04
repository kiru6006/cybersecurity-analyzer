from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_risk_simulator_calibration_vectors():
    with TestClient(app) as client:
        ciso = _login(client, "usr-apex-ciso")

        # DOC-10 Hero Demo vector: Crown-jewel Tier-0 payment PII exposed to internet -> floor 95 CRITICAL
        hero = client.post(
            "/api/v1/risk/simulate",
            json={
                "cvss_base": 7.5,
                "epss_score": 0.40,
                "in_cisa_kev": False,
                "internet_exposed": True,
                "criticality_tier": "tier_0",
                "data_classification": "payment_pii",
                "has_compensating_control": False,
                "reachable_services_count": 2,
                "issue_type": "misconfiguration",
            },
            headers=ciso,
        )
        assert hero.status_code == 200
        h_body = hero.json()
        assert h_body["score"] >= 95
        assert h_body["band"] == "critical"
        assert h_body["override_applied"] is True
        assert len(h_body["factors"]) == 7

        # DOC-10 Low-risk internal dev dependency vector -> LOW band
        low = client.post(
            "/api/v1/risk/simulate",
            json={
                "cvss_base": 5.3,
                "epss_score": 0.02,
                "in_cisa_kev": False,
                "internet_exposed": False,
                "criticality_tier": "tier_3",
                "data_classification": "internal",
                "has_compensating_control": True,
                "reachable_services_count": 0,
                "issue_type": "vulnerability",
            },
            headers=ciso,
        ).json()
        assert low["band"] == "low"
        assert low["score"] < 35


def test_finding360_explainability_and_threat_intel_isolation():
    with TestClient(app) as client:
        soc = _login(client, "usr-apex-soc")
        admin = _login(client, "usr-apex-admin")

        # Finding 360 includes 7-factor explanation + matched threat actors
        f360 = client.get("/api/v1/findings/fnd-apex-001", headers=soc).json()
        assert "risk_explanation" in f360
        assert len(f360["risk_explanation"]["factors"]) == 7
        actor_names = {a["actor_name"] for a in f360["matched_threat_actors"]}
        assert "Scattered-Spider-Cloud" in actor_names

        # Threat Intelligence Overview enforces tenant isolation & ATT&CK heatmap
        ti = client.get("/api/v1/threat-intel/overview", headers=soc).json()
        inc_ids = {i["id"] for i in ti["correlated_incidents"]}
        assert "inc-apex-101" in inc_ids
        assert "inc-deccan-901" not in inc_ids  # Cross-tenant incident isolated
        assert len(ti["adversary_exposures"]) >= 3
        assert len(ti["kev_epss_watchlist"]) >= 3
        assert any(h["technique_id"] == "T1190" for h in ti["mitre_heatmap"])

        # Recalculate tenant risk scores + verify unbroken SHA-256 audit chain
        recalc = client.post("/api/v1/risk/recalculate", headers=soc)
        assert recalc.status_code == 200
        assert recalc.json()["evaluated"] >= 5
        assert client.post("/api/v1/audit/verify", headers=soc).json()["valid"] is True

        # Platform Admin blocked from Threat Intelligence Overview
        assert client.get("/api/v1/threat-intel/overview", headers=admin).status_code == 403
