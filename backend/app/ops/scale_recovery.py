from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ScaleRecoveryGate:
    metric: str
    measured: float | bool
    target: float | bool
    comparator: str
    passed: bool
    evidence: str


def evaluate_scale_recovery_evidence(
    load_report: dict[str, Any],
    recovery_report: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate P8-07 staging evidence against DOC-02 PoC targets."""
    if load_report.get("environment") != "staging":
        raise ValueError("Load evidence must come from the staging environment")
    if recovery_report.get("environment") != "staging":
        raise ValueError("Recovery evidence must come from the staging environment")

    definitions = (
        (
            "ingest_events_per_second",
            float(load_report["ingest_events_per_second"]),
            500.0,
            ">=",
            "NFR-01 end-to-end ingest throughput",
        ),
        (
            "concurrent_users",
            float(load_report["concurrent_users"]),
            100.0,
            ">=",
            "NFR-03 concurrent analyst users",
        ),
        (
            "read_p95_ms",
            float(load_report["read_p95_ms"]),
            300.0,
            "<=",
            "NFR-04 read latency",
        ),
        (
            "request_error_rate_pct",
            float(load_report["request_error_rate_pct"]),
            1.0,
            "<=",
            "P8-07 load-test error budget",
        ),
        (
            "dropped_iterations",
            float(load_report["dropped_iterations"]),
            0.0,
            "==",
            "k6 arrival-rate capacity",
        ),
        (
            "raw_thresholds_passed",
            bool(load_report["raw_thresholds_passed"]),
            True,
            "==",
            "Raw k6 threshold result",
        ),
        (
            "rpo_minutes",
            float(recovery_report["rpo_minutes"]),
            1440.0,
            "<=",
            "NFR-07 PoC RPO (24 hours)",
        ),
        (
            "rto_minutes",
            float(recovery_report["rto_minutes"]),
            480.0,
            "<=",
            "NFR-07 PoC RTO (8 hours)",
        ),
        (
            "restore_integrity_valid",
            bool(recovery_report["restore_integrity_valid"]),
            True,
            "==",
            "Restored database integrity verification",
        ),
        (
            "audit_chain_valid",
            bool(recovery_report["audit_chain_valid"]),
            True,
            "==",
            "Restored audit-chain verification",
        ),
        (
            "backup_encrypted",
            bool(recovery_report["backup_encrypted"]),
            True,
            "==",
            "Protected-backup control",
        ),
    )

    gates: list[ScaleRecoveryGate] = []
    for metric, measured, target, comparator, evidence in definitions:
        if comparator == ">=":
            passed = float(measured) >= float(target)
        elif comparator == "<=":
            passed = float(measured) <= float(target)
        elif isinstance(measured, bool):
            passed = measured == target
        else:
            passed = float(measured) == float(target)
        gates.append(
            ScaleRecoveryGate(
                metric=metric,
                measured=measured,
                target=target,
                comparator=comparator,
                passed=passed,
                evidence=evidence,
            )
        )

    return {
        "status": "PASS" if all(gate.passed for gate in gates) else "FAIL",
        "scope": "P8-07 staging scale and recovery evidence",
        "load_run_id": load_report.get("run_id"),
        "recovery_drill_id": recovery_report.get("drill_id"),
        "gates": [asdict(gate) for gate in gates],
        "limitations": [
            "A passing report applies only to the recorded staging topology and dataset.",
            "Pilot or production promotion still requires review of raw k6 output and restore logs.",
        ],
    }
