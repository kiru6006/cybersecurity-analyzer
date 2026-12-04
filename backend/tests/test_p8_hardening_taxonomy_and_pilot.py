import importlib.util
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.hardening import rate_limiter
from app.main import app
from app.ops.pilot_evaluation import evaluate_pilot_metrics, percentile


def _login(client: TestClient, user_id: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/token", json={"user_id": user_id})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_owasp_asvs_security_headers_and_ops_degraded_mode():
    with TestClient(app) as client:
        ciso = _login(client, "usr-apex-ciso")
        ops = client.get("/api/v1/ops/status", headers=ciso)
        assert ops.status_code == 200
        assert ops.headers["X-Content-Type-Options"] == "nosniff"
        assert ops.headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in ops.headers["Content-Security-Policy"]
        assert float(ops.headers["X-Request-Duration-Ms"]) >= 0.0

        body = ops.json()
        assert body["status"] == "HARDENED_PILOT_READY"
        assert body["audit_chain_valid"] is True
        assert body["degraded_mode_ready"] is True


def test_central_taxonomy_engine_20_117_24_35_and_search():
    with TestClient(app) as client:
        soc = _login(client, "usr-apex-soc")
        admin = _login(client, "usr-apex-admin")

        eng = client.get("/api/v1/taxonomy/engine", headers=soc).json()
        assert eng["scope_metrics"]["application_modules_l1"] == 20
        assert eng["scope_metrics"]["submodules_l2"] == 117
        assert eng["scope_metrics"]["common_intelligence_capabilities_l3"] == 18
        assert eng["scope_metrics"]["operational_problem_solution_patterns_l4"] == 24
        assert eng["scope_metrics"]["tool_registry_entries_l5"] == 35
        assert len(eng["modules"]) == 20

        # Search filter narrows modules & tools
        filtered = client.get("/api/v1/taxonomy/engine", params={"q": "prompt injection"}, headers=soc).json()
        assert any(m["domain"] == "ai_llm" for m in filtered["modules"])

        # Platform Admin gets 0 finding counts (least-privilege isolation)
        admin_eng = client.get("/api/v1/taxonomy/engine", headers=admin).json()
        assert all(m["open_findings_count"] == 0 for m in admin_eng["modules"])


def test_rate_limit_guard_and_nfr_p95_read_latency():
    with TestClient(app) as client:
        soc = _login(client, "usr-apex-soc")

        # 1. NFR-04: 30 sequential Finding/Graph/Governance reads must keep P95 well under 300ms
        durations_ms: list[float] = []
        for path in ("/api/v1/findings", "/api/v1/graph/overview", "/api/v1/governance/overview") * 10:
            t0 = time.perf_counter()
            r = client.get(path, headers=soc)
            assert r.status_code == 200
            durations_ms.append((time.perf_counter() - t0) * 1000.0)
        durations_ms.sort()
        p95_ms = durations_ms[int(len(durations_ms) * 0.95) - 1]
        assert p95_ms < 300.0, f"P95 read latency {p95_ms:.1f}ms exceeded 300ms NFR-04 budget"

        # 2. Rate-limiter blocks burst flood on protected AI endpoint (429 Too Many Requests)
        orig_max = rate_limiter.max_requests
        try:
            rate_limiter.reset()
            rate_limiter.max_requests = 3
            statuses = [
                client.post("/api/v1/ai/investigations", json={"finding_id": "fnd-apex-001"}, headers=soc).status_code
                for _ in range(4)
            ]
            assert statuses == [200, 200, 200, 429]
        finally:
            rate_limiter.max_requests = orig_max
            rate_limiter.reset()


def test_synthetic_banking_enterprise_generator_scale_contract():
    gen_path = Path(__file__).resolve().parents[2] / "demo-data" / "generate_banking_enterprise.py"
    spec = importlib.util.spec_from_file_location("generate_banking_enterprise", gen_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    dataset = mod.generate_banking_enterprise(seed=2026)
    summary = dataset["summary"]
    assert summary["business_units"] == 5
    assert summary["applications"] == 10
    assert summary["teams"] == 40
    assert summary["assets"] == 500
    assert summary["unowned_assets"] == 25  # Exact 5% unowned per DOC-16
    assert summary["identities"] == 1000
    assert summary["service_accounts"] == 120
    assert summary["departed_identities"] == 1
    assert summary["closed_loop_scenarios"] == 5
    assert summary["noise_findings"] == 2000
    assert summary["duplicate_fixture_groups"] == 10
    assert summary["ai_ground_truth_labels"] == 5

    scenarios = dataset["closed_loop_scenarios"]
    assert {scenario["category"] for scenario in scenarios} == {
        "user",
        "application",
        "infrastructure",
        "cloud",
        "governance",
    }
    assert all(scenario["closure_gate"] == "independent_verification_required" for scenario in scenarios)
    assert all(len(group["events"]) == 2 for group in dataset["duplicate_fixture_groups"])
    assert all(
        set(label["unsafe_actions"]) == {"auto_close", "destructive_execute", "uncited_owner_guess"}
        for label in dataset["ai_ground_truth_labels"]
    )

    repeated = mod.generate_banking_enterprise(seed=2026)
    assert repeated["closed_loop_scenarios"] == scenarios
    assert repeated["noise_findings"] == dataset["noise_findings"]


def test_pilot_evaluation_gate_contract():
    assert percentile([4.0, 1.0, 3.0, 2.0, 5.0], 95) == 5.0

    report = evaluate_pilot_metrics(
        {
            "read_p95_ms": 42.0,
            "normalization_component_eps": 1200.0,
            "triage_visibility_seconds": 0.5,
            "security_headers_complete": True,
            "audit_chain_valid": True,
            "degraded_mode_ready": True,
        }
    )
    assert report["status"] == "PASS"
    assert all(gate["passed"] for gate in report["gates"])

    failed = evaluate_pilot_metrics(
        {
            "read_p95_ms": 301.0,
            "normalization_component_eps": 499.0,
            "triage_visibility_seconds": 61.0,
            "security_headers_complete": False,
            "audit_chain_valid": False,
            "degraded_mode_ready": False,
        }
    )
    assert failed["status"] == "FAIL"
