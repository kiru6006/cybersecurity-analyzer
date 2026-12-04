# DOC-10 Contextual Risk Engine

Status: PLAN · Owner: Sr Cybersecurity Expert · Source: `cyber-spec.md` §13, `4.md` §10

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

## To complete for DRAFT
Factor normalisation functions · calibration on demo data · unit-test vectors.
