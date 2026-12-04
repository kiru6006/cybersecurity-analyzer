# DOC-10 Contextual Risk Engine

Status: DRAFT · Owner: Sr Cybersecurity Expert · Trace: `cyber-spec.md` §13, `4.md` §10

## Model (configurable weights per tenant/domain)
$$
Risk = 100 \cdot \min\left(1,\ \sum_i w_i f_i\right) \quad f_i \in [0,1]
$$
| Factor | Source | Default w |
|---|---|---|
| Technical severity | CVSS / scanner severity | 0.15 |
| Exploitability | EPSS, KEV, public exploit | 0.25 |
| External exposure | internet-facing, graph path from internet | 0.15 |
| Business criticality | asset/service tier | 0.20 |
| Data sensitivity | data class (PII, payment) | 0.10 |
| Control weakness | missing compensating controls | 0.05 |
| Blast radius | reachable critical nodes | 0.10 |

## Overrides (floor to Critical)
In KEV + exposed · confirmed incident · crown-jewel service · regulatory trigger (e.g. personal data breach).

## Outputs
`score, band, confidence, factor_breakdown[], override_reason` — always shown in UI ("why this score").

## Later (P2)
Predictive risk, weak-link analysis ("fix X → N attack paths collapse"), SOC capacity forecast.

## Factor Normalisation & Calibration Vectors
- `f_severity = cvss_base / 10.0`; `f_exploit = max(epss, 1.0 if in_kev else 0.0)`; `f_exposure = 1.0` (internet), `0.5` (DMZ/VPC), `0.15` (isolated); `f_crit = {tier_0:1.0, tier_1:0.75, tier_2:0.4, tier_3:0.15}`.
- **Reference Vector (Hero Demo — Public Payment Bucket):** `in_kev=false, exposure=1.0, tier_0=1.0, data=payment(1.0)` + crown-jewel override → **Score 95 (`CRITICAL`)**, SLA 24h.
- **Internal Dev Dependency CVE (non-KEV, EPSS 0.02, tier_3):** → **Score 21 (`LOW`)**, SLA 90d.
