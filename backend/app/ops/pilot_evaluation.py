from dataclasses import asdict, dataclass
from math import ceil
from typing import Any


@dataclass(frozen=True)
class EvaluationGate:
    metric: str
    measured: float | bool
    target: float | bool
    comparator: str
    passed: bool
    evidence: str


def percentile(values: list[float], percentile_rank: float) -> float:
    """Return the nearest-rank percentile for a non-empty measurement set."""
    if not values:
        raise ValueError("At least one measurement is required")
    if not 0 < percentile_rank <= 100:
        raise ValueError("percentile_rank must be in the range (0, 100]")
    ordered = sorted(values)
    index = max(0, ceil((percentile_rank / 100) * len(ordered)) - 1)
    return ordered[index]


def evaluate_pilot_metrics(metrics: dict[str, float | bool]) -> dict[str, Any]:
    """Evaluate the repeatable local pilot gates defined by DOC-02 and DOC-15.

    These gates prove functional budgets against the deterministic pilot fixture.
    They are not a substitute for distributed staging load, HA/DR, or penetration tests.
    """
    definitions = (
        ("read_p95_ms", 300.0, "<=", "NFR-04 read latency"),
        (
            "normalization_component_eps",
            500.0,
            ">=",
            "NFR-01 normalizer component budget; end-to-end ingest remains a staging gate",
        ),
        ("triage_visibility_seconds", 60.0, "<=", "NFR-05 source-to-visible freshness"),
        ("security_headers_complete", True, "==", "NFR-13 response hardening"),
        ("audit_chain_valid", True, "==", "NFR-10 immutable audit verification"),
        ("degraded_mode_ready", True, "==", "G-04 degraded-mode readiness"),
    )

    gates: list[EvaluationGate] = []
    for metric, target, comparator, evidence in definitions:
        if metric not in metrics:
            raise ValueError(f"Missing required pilot metric: {metric}")
        measured = metrics[metric]
        if comparator == "<=":
            passed = float(measured) <= float(target)
        elif comparator == ">=":
            passed = float(measured) >= float(target)
        else:
            passed = measured == target
        gates.append(
            EvaluationGate(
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
        "scope": "deterministic local pilot fixture",
        "gates": [asdict(gate) for gate in gates],
        "limitations": [
            "Does not prove end-to-end 500 eps ingest, 100-user concurrency, or multi-node capacity.",
            "Does not replace staging penetration, restore, failover, or WCAG audits.",
        ],
    }
