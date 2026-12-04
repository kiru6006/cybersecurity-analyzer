# DOC-04 Roles, Permissions & RACI

Status: PLAN · Owner: Sr Cybersecurity Expert + Sr BA · Source: `cyber-spec.md` §4, `4.md` §4, `cyber-brd.md` role tables

## Role groups
- **Leadership/Governance:** Board/CEO, CISO, CIO, CTO, CRO, DPO, Compliance, Legal, Internal Audit
- **Operational cyber:** SOC Mgr, L1/L2/L3, Incident Commander, Threat Hunter, CTI, Forensics, Malware, Detection Eng, Vuln Analyst, Pen Tester, Red/Blue/Purple
- **Technology/Business:** Security Architect, AppSec, Eng Mgr, Developer, DevSecOps, Cloud/Network/DBA/IAM/PAM/SysAdmin, IT Service Owner, Business Asset Owner, Vendor Mgr, HR, Employee

## PoC role set (7 personas)
| Role | Sees | Can do |
|---|---|---|
| CISO | Risk trend by domain/BU, weak links, SLA breaches | Approve exceptions, view all (read) |
| SOC Analyst | Triage queue, Finding 360°, graph | Triage, escalate, request containment |
| AppSec Engineer | Findings on owned repos/services | Plan fix, link PR, request verification |
| Cloud/DevSecOps | Cloud/IaC/K8s findings on owned assets | Plan fix, Terraform diff, request verification |
| IAM Admin | Identity findings | Revoke/reset (approval gated) |
| GRC/DPO | Control gaps, evidence, breach clock | Map controls, accept evidence, export packs |
| Business Owner | Own services' risk | Accept risk (time-bound), approve disruptive fix |
| Platform Admin | Config | Connectors, roles, policies — **no finding data by default** |

## Default RACI by issue type (configurable)
| Issue type | R | A | C | I |
|---|---|---|---|---|
| Vulnerability (app) | Developer team | AppSec lead | SOC | Service owner |
| Vulnerability (infra) | Infra/SysAdmin | Infra lead | VM lead | Service owner |
| Misconfiguration (cloud) | Cloud team | Cloud security lead | DevSecOps | Service owner |
| Security alert | SOC L1 | SOC Mgr | CTI | — |
| Incident | Incident responder | Incident Commander | Legal, DPO | CISO |
| Control gap | Control owner | GRC lead | Architect | CISO |
| Data breach | IR team | CISO | Legal, DPO | Board |

## Authorization model
RBAC (role) + ABAC (tenant, BU, ownership edge, data class) evaluated by OPA. Separation of duties: requester ≠ approver for destructive actions and exceptions.

## To complete for DRAFT
Full permission matrix (role × resource × action) · escalation chains · OPA policy outlines.
