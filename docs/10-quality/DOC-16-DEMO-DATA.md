# DOC-16 Demo Data — Synthetic Banking Enterprise

Status: DRAFT · Owner: Sr Data Architect + Cyber Expert · Trace: `cyber-spec.md` §15, `4.md` §16

## Shape
5 BUs (Retail, Corporate, Payments, Treasury, Shared IT) · 10 applications (Net banking, Mobile API, UPI switch, Card mgmt, Core banking adapter, Loan origination, CRM, HRMS, Data lake, Internal portal) · 500 assets · 1,000 identities (incl. 120 service accounts) · 40 teams · repos with CODEOWNERS · AWS-style cloud account.

## Scenarios (closed loop, from spec §15)
1. **User:** MFA-fatigue → account takeover on Payments ops user.
2. **App:** SQLi + vulnerable dependency (KEV) in Net banking repo commit.
3. **Infra:** unpatched internet-facing server with RCE CVE.
4. **Cloud:** public storage bucket holding payment data (Finding 360° hero demo).
5. **Governance:** expired risk exception + failed control test.
Plus noise: 2,000 low-value findings, duplicates across Trivy/Wazuh, 5% unowned assets, 1 departed employee owner.

## Generator
Python (Faker + seeded), deterministic, outputs native scanner formats (Wazuh JSON, Trivy JSON, Prowler OCSF) so connectors are exercised for real. Labels file for AI eval ground truth.
