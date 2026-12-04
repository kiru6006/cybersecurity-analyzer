from dataclasses import dataclass

from app.core.taxonomy import BusinessImpact

CRITICALITY_MAP: dict[str, float] = {
    "tier_0": 1.0,
    "tier_1": 0.75,
    "tier_2": 0.40,
    "tier_3": 0.15,
}

DATA_SENSITIVITY_MAP: dict[str, float] = {
    "payment_pii": 1.0,
    "financial_restricted": 0.95,
    "pii": 0.85,
    "confidential": 0.55,
    "internal": 0.20,
}

WEIGHTS: dict[str, float] = {
    "technical_severity": 0.15,
    "exploitability": 0.25,
    "external_exposure": 0.15,
    "business_criticality": 0.20,
    "data_sensitivity": 0.10,
    "control_weakness": 0.05,
    "blast_radius": 0.10,
}


@dataclass(frozen=True)
class RiskInputs:
    cvss_base: float = 7.5
    epss_score: float = 0.35
    in_cisa_kev: bool = False
    internet_exposed: bool = False
    criticality_tier: str = "tier_1"
    data_classification: str = "confidential"
    has_compensating_control: bool = False
    reachable_services_count: int = 1
    issue_type: str = "vulnerability"
    regulatory_residency_trigger: bool = False


def score_to_band(score: int) -> str:
    if score >= 88:
        return BusinessImpact.CRITICAL
    if score >= 70:
        return BusinessImpact.HIGH
    if score >= 45:
        return BusinessImpact.MEDIUM
    return BusinessImpact.LOW


def evaluate_contextual_risk(inp: RiskInputs) -> dict:
    """Explainable 7-factor Contextual Risk Engine with floor overrides (DOC-10)."""
    f_sev = max(0.0, min(1.0, inp.cvss_base / 10.0))
    f_exp = 1.0 if inp.in_cisa_kev else max(0.0, min(1.0, inp.epss_score))
    f_ext = 1.0 if inp.internet_exposed else 0.30
    f_crit = CRITICALITY_MAP.get(inp.criticality_tier, 0.50)
    f_data = DATA_SENSITIVITY_MAP.get(inp.data_classification, 0.50)
    f_ctrl = 0.20 if inp.has_compensating_control else 1.0
    f_blast = min(1.0, max(0.15, inp.reachable_services_count / 3.0))

    raw_factors = [
        ("technical_severity", "Technical Severity (CVSS)", WEIGHTS["technical_severity"], f_sev),
        ("exploitability", "Exploitability (EPSS / CISA KEV)", WEIGHTS["exploitability"], f_exp),
        ("external_exposure", "External Attack Exposure", WEIGHTS["external_exposure"], f_ext),
        ("business_criticality", "Business Service Criticality", WEIGHTS["business_criticality"], f_crit),
        ("data_sensitivity", "Data Sensitivity Class", WEIGHTS["data_sensitivity"], f_data),
        ("control_weakness", "Control Gap / Unverified State", WEIGHTS["control_weakness"], f_ctrl),
        ("blast_radius", "Graph Blast Radius", WEIGHTS["blast_radius"], f_blast),
    ]

    weighted_sum = sum(w * val for _, _, w, val in raw_factors)
    base_score = round(100 * min(1.0, weighted_sum))

    override_reason: str | None = None
    final_score = base_score

    # Mandatory floor overrides (DOC-10)
    if inp.criticality_tier == "tier_0" and inp.data_classification == "payment_pii" and inp.internet_exposed:
        if final_score < 95:
            final_score = 95
        override_reason = "Crown-jewel Tier-0 payment PII exposed to internet (floor 95)"
    elif inp.issue_type == "incident" and final_score < 94:
        final_score = 94
        override_reason = "Confirmed active security incident (floor 94)"
    elif inp.in_cisa_kev and inp.internet_exposed and final_score < 92:
        final_score = 92
        override_reason = "CISA KEV actively exploited vulnerability on internet-exposed asset (floor 92)"
    elif inp.regulatory_residency_trigger and final_score < 84:
        final_score = 84
        override_reason = "DPDP cross-border PII residency trigger (floor 84)"

    band = score_to_band(final_score)
    return {
        "score": final_score,
        "base_score": base_score,
        "band": band,
        "confidence": 0.96 if inp.in_cisa_kev else 0.92,
        "override_applied": override_reason is not None,
        "override_reason": override_reason,
        "factors": [
            {
                "key": key,
                "label": label,
                "weight": w,
                "normalized_value": round(val, 2),
                "weighted_points": round(w * val * 100, 1),
            }
            for key, label, w, val in raw_factors
        ],
    }
