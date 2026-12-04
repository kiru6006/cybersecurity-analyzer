import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEST_DB_PATH = Path("/tmp/test_cybersentinel_p1.db")
os.environ["CS_DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"

from app.audit.service import AuditEvent  # noqa: E402
from app.core.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.seed import seed_demo_data  # noqa: E402


@pytest.fixture(autouse=True)
def reset_db():
    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_demo_data(db)
    yield
    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_login_and_taxonomy_axes():
    with TestClient(app) as client:
        tax = client.get("/api/v1/taxonomy").json()
        assert len(tax["domains"]) == 20
        assert len(tax["surfaces"]) == 15
        assert len(tax["issue_types"]) == 10

        headers = _login(client, "usr-apex-ciso")
        me = client.get("/api/v1/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["tenant_id"] == "tenant-apex-bank"
        assert me.json()["residency_region"] == "ap-south-1"


def test_strict_cross_tenant_isolation_and_audit_deny():
    with TestClient(app) as client:
        apex_soc = _login(client, "usr-apex-soc")
        deccan_soc = _login(client, "usr-deccan-soc")

        apex_list = client.get("/api/v1/findings", headers=apex_soc).json()
        assert all(f["tenant_id"] == "tenant-apex-bank" for f in apex_list)
        assert all(f["id"] != "fnd-deccan-901" for f in apex_list)

        deccan_list = client.get("/api/v1/findings", headers=deccan_soc).json()
        assert [f["id"] for f in deccan_list] == ["fnd-deccan-901"]

        # Cross-tenant direct ID probe returns 404 (prevents enumeration) & records SECURITY_DENY
        probe = client.get("/api/v1/findings/fnd-deccan-901", headers=apex_soc)
        assert probe.status_code == 404

        audit_events = client.get("/api/v1/audit/events", headers=apex_soc).json()
        assert audit_events[0]["outcome"] == "SECURITY_DENY"
        assert audit_events[0]["detail"]["cross_tenant_blocked"] is True


def test_platform_admin_blocked_from_security_findings():
    with TestClient(app) as client:
        admin_headers = _login(client, "usr-apex-admin")
        res = client.get("/api/v1/findings", headers=admin_headers)
        assert res.status_code == 403


def test_category_pivot_and_role_projection():
    with TestClient(app) as client:
        ciso = _login(client, "usr-apex-ciso")
        # 3.md §6 success criterion: critical Cloud misconfigurations in one query
        pivoted = client.get(
            "/api/v1/findings",
            params={"domain": "cloud", "issue_type": "misconfiguration", "impact": "critical"},
            headers=ciso,
        ).json()
        assert [f["id"] for f in pivoted] == ["fnd-apex-001"]

        # Unowned queue filter (BR-01)
        unowned = client.get("/api/v1/findings", params={"unowned_only": True}, headers=ciso).json()
        assert [f["id"] for f in unowned] == ["fnd-apex-005"]

        # AppSec engineer sees only app/api/supply_chain/ai_llm scoped findings
        appsec = _login(client, "usr-apex-appsec")
        appsec_ids = {f["id"] for f in client.get("/api/v1/findings", headers=appsec).json()}
        assert "fnd-apex-002" in appsec_ids
        assert "fnd-apex-001" not in appsec_ids  # Cloud finding hidden from AppSec queue


def test_separation_of_duties_and_verified_closure_gate():
    with TestClient(app) as client:
        cloud_lead = _login(client, "usr-apex-cloud")
        ciso = _login(client, "usr-apex-ciso")
        soc = _login(client, "usr-apex-soc")

        # BR-04: Requester (usr-apex-cloud) cannot approve own destructive remediation
        self_approve = client.post(
            "/api/v1/approvals/apr-apex-001/decide",
            json={"decision": "APPROVED", "note": "Self approving"},
            headers=cloud_lead,
        )
        assert self_approve.status_code == 403

        # Distinct approver (CISO) succeeds
        ciso_approve = client.post(
            "/api/v1/approvals/apr-apex-001/decide",
            json={"decision": "APPROVED", "note": "Approved within settlement maintenance window"},
            headers=ciso,
        )
        assert ciso_approve.status_code == 200
        assert ciso_approve.json()["status"] == "APPROVED"

        # BR-02: Cannot close fnd-apex-001 before independent verification passes
        premature_close = client.patch(
            "/api/v1/findings/fnd-apex-001/stage",
            json={"stage": "closed", "note": "Trying to close without rescan"},
            headers=soc,
        )
        assert premature_close.status_code == 409

        # Run independent verification rescan -> then close succeeds
        verify_res = client.post("/api/v1/findings/fnd-apex-001/verify", headers=soc)
        assert verify_res.status_code == 200
        assert verify_res.json()["verified_rescan"] is True

        valid_close = client.patch(
            "/api/v1/findings/fnd-apex-001/stage",
            json={"stage": "closed", "note": "Verified by Prowler rescan"},
            headers=soc,
        )
        assert valid_close.status_code == 200
        assert valid_close.json()["lifecycle_stage"] == "closed"


def test_cryptographic_audit_hash_chain_tamper_detection():
    with TestClient(app) as client:
        ciso = _login(client, "usr-apex-ciso")
        check_ok = client.post("/api/v1/audit/verify", headers=ciso).json()
        assert check_ok["valid"] is True
        assert check_ok["checked_count"] >= 2

        # Simulate DB tampering on seq=1 record
        with SessionLocal() as db:
            ev = db.query(AuditEvent).filter_by(tenant_id="tenant-apex-bank", seq=1).one()
            ev.outcome = "TAMPERED"
            db.commit()

        check_tampered = client.post("/api/v1/audit/verify", headers=ciso).json()
        assert check_tampered["valid"] is False
        assert check_tampered["broken_at_seq"] == 1
