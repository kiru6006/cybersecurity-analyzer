from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    response = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_p8_08_acknowledge_escalate_and_approve_journey_is_audited():
    with TestClient(app) as client:
        soc = _login(client, "usr-apex-soc")
        ciso = _login(client, "usr-apex-ciso")

        acknowledged = client.patch(
            "/api/v1/findings/fnd-apex-002/stage",
            json={"stage": "triaged", "note": "Acknowledged from responsive Finding 360 actions"},
            headers=soc,
        )
        assert acknowledged.status_code == 200
        assert acknowledged.json()["lifecycle_stage"] == "triaged"

        escalated = client.post(
            "/api/v1/remediation/findings/fnd-apex-002/escalate",
            json={"reason": "Immediate accountable-owner review requested"},
            headers=soc,
        )
        assert escalated.status_code == 200
        assert escalated.json()["status"] == "ESCALATED"
        assert escalated.json()["level"] == "MANUAL"

        repeated = client.post(
            "/api/v1/remediation/findings/fnd-apex-002/escalate",
            json={"reason": "Repeated tap must remain idempotent"},
            headers=soc,
        )
        assert repeated.status_code == 200
        assert repeated.json()["status"] == "ALREADY_ESCALATED"

        approved = client.post(
            "/api/v1/approvals/apr-apex-001/decide",
            json={"decision": "APPROVED", "note": "Approved from responsive Finding 360 actions"},
            headers=ciso,
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "APPROVED"

        assert client.post("/api/v1/audit/verify", headers=ciso).json()["valid"] is True
