import pytest

from app.ops.scale_recovery import evaluate_scale_recovery_evidence


PASSING_LOAD = {
    "environment": "staging",
    "run_id": "load-2026-12-04",
    "ingest_events_per_second": 512.4,
    "concurrent_users": 100,
    "read_p95_ms": 241.8,
    "request_error_rate_pct": 0.2,
    "dropped_iterations": 0,
    "raw_thresholds_passed": True,
}
PASSING_RECOVERY = {
    "environment": "staging",
    "drill_id": "dr-2026-12-04",
    "rpo_minutes": 12.0,
    "rto_minutes": 44.0,
    "restore_integrity_valid": True,
    "audit_chain_valid": True,
    "backup_encrypted": True,
}


def test_p8_07_evaluator_accepts_complete_staging_evidence():
    report = evaluate_scale_recovery_evidence(PASSING_LOAD, PASSING_RECOVERY)

    assert report["status"] == "PASS"
    assert len(report["gates"]) == 11
    assert all(gate["passed"] for gate in report["gates"])


def test_p8_07_evaluator_rejects_missed_scale_and_recovery_targets():
    load = {**PASSING_LOAD, "ingest_events_per_second": 499.9, "read_p95_ms": 301.0}
    recovery = {**PASSING_RECOVERY, "rto_minutes": 481.0, "audit_chain_valid": False}

    report = evaluate_scale_recovery_evidence(load, recovery)

    assert report["status"] == "FAIL"
    failed = {gate["metric"] for gate in report["gates"] if not gate["passed"]}
    assert failed == {"ingest_events_per_second", "read_p95_ms", "rto_minutes", "audit_chain_valid"}


def test_p8_07_evaluator_refuses_local_results_as_staging_proof():
    with pytest.raises(ValueError, match="staging environment"):
        evaluate_scale_recovery_evidence({**PASSING_LOAD, "environment": "local"}, PASSING_RECOVERY)
