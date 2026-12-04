from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_governance_posture_sod_exception_expiry_and_custody_pack():
    with TestClient(app) as client:
        appsec = _login(client, "usr-apex-appsec")
        grc = _login(client, "usr-apex-grc")
        ciso = _login(client, "usr-apex-ciso")
        admin = _login(client, "usr-apex-admin")

        # 1. Platform Admin blocked from Governance findings/exceptions; GRC sees tenant-isolated data
        assert client.get("/api/v1/governance/overview", headers=admin).status_code == 403
        gov = client.get("/api/v1/governance/overview", headers=grc).json()
        assert len(gov["frameworks"]) >= 4
        assert all(ex["id"] != "exc-deccan-901" for ex in gov["exceptions"])

        # 2. AppSec cannot approve own exception; GRC/DPO approves exc-apex-pending -> finding becomes ACCEPTED
        denied_role = client.post(
            "/api/v1/governance/exceptions/exc-apex-pending/decide",
            json={"decision": "APPROVED"},
            headers=appsec,
        )
        assert denied_role.status_code == 403

        approved = client.post(
            "/api/v1/governance/exceptions/exc-apex-pending/decide",
            json={"decision": "APPROVED"},
            headers=grc,
        )
        assert approved.status_code == 200
        f_accepted = client.get("/api/v1/findings/fnd-apex-002", headers=ciso).json()
        assert f_accepted["lifecycle_stage"] == "accepted"

        # 3. Exception Expiry Sweep transitions overdue exc-apex-expired -> EXPIRED and reopens fnd-apex-005
        sweep = client.post("/api/v1/governance/exceptions/expiry-sweep", headers=grc).json()
        assert "exc-apex-expired" in sweep["expired_exceptions"]
        assert "fnd-apex-005" in sweep["reopened_findings"]
        f_reopened = client.get("/api/v1/findings/fnd-apex-005", headers=ciso).json()
        assert f_reopened["lifecycle_stage"] == "reopened"

        # 4. Regulatory Breach Clock notification sign-off by DPO
        notified = client.post("/api/v1/governance/breach-clocks/brc-apex-certin/notify", headers=grc)
        assert notified.status_code == 200
        assert notified.json()["status"] == "NOTIFIED"

        # 5. Legal-grade signed Chain-of-Custody Evidence Pack export
        pack = client.post("/api/v1/governance/evidence-pack", json={"framework": "DPDP"}, headers=grc)
        assert pack.status_code == 200
        manifest = pack.json()
        assert manifest["audit_chain_valid"] is True
        assert manifest["evidence_count"] >= 2
        assert len(manifest["manifest_sha256"]) == 64
        assert manifest["hmac_signature"].startswith("hmac-sha256=")

        # Verify overall SHA-256 audit chain remains unbroken
        assert client.post("/api/v1/audit/verify", headers=ciso).json()["valid"] is True
