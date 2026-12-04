# DOC-04 Roles, Permissions & RACI

Status: DRAFT · Owner: Sr Cybersecurity Expert + Sr BA · Trace: `cyber-spec.md` §4, `4.md` §4, `cyber-brd.md` role tables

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

## Permission Matrix (Role × Resource × Action)
| Role Slug | `findings:read` | `findings:triage` | `remediation:write` | `approval:decide` | `exception:approve` | `tenant:admin` | `audit:read` |
|---|---|---|---|---|---|---|---|
| `ciso` | tenant-all | — | — | high/critical | yes (SoD) | — | tenant-all |
| `soc_analyst` | tenant-all | yes | propose | — | — | — | scoped |
| `appsec_engineer` | app/api/supply_chain | — | owned | — | — | — | owned |
| `cloud_devsecops` | cloud/infra/k8s | — | owned | — | — | — | owned |
| `iam_admin` | iam/pam/user | — | owned | — | — | — | owned |
| `grc_dpo` | tenant-all | — | controls | — | review | — | tenant-all |
| `business_owner` | owned-services | — | — | disruptive-fix | request | — | owned |
| `platform_admin` | **DENY** | — | — | — | — | yes | config-only |

## Policy Invariants
1. `input.user.tenant_id == resource.tenant_id` (hard deny across tenants).
2. `platform_admin` denied `findings:*` and `evidence:*` unless break-glass session approved by `ciso` + `grc_dpo`.
3. `approval:decide` and `exception:approve` require `input.user.id != resource.requester_id`.
