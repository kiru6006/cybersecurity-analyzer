# DOC-09 Scanner & Enterprise Connectors

Status: PLAN · Owner: Sr Python Engineer · Source: `cyber-spec.md` §6, §16–17, `3.md` §2.5

## Connector contract
`Connector{ id, kind[pull|push|file], auth(vault ref), scope, schedule, fetch(), map_to_ocsf(), write_back?() , health() }`. Each connector ships fixtures + mapping tests.

## PoC connectors (P-3)
| Connector | Mode | Surface | OCSF class |
|---|---|---|---|
| Wazuh | webhook | Endpoint/Infra | Detection Finding (2004) |
| Trivy (image/SCA/IaC) | file/CI JSON | App/Container/Supply chain | Vulnerability Finding (2002) |
| Prowler | file/API | Cloud | Compliance Finding (2003) |
| CMDB/CSV + CODEOWNERS + IdP groups | file/API | Ownership | — (graph) |
| CISA KEV, EPSS, MITRE ATT&CK | scheduled pull | Enrichment | — |

## Write-back (P-5)
Jira/ServiceNow ticket create/update · Slack/Teams notify · GitHub PR comment/issue · rescan trigger. All write-back approval-gated where disruptive.

## Later
Semgrep, ZAP, Gitleaks, Checkov, Zeek/Suricata, Entra/Okta, CrowdStrike/Defender, Qualys/Tenable, Purview, Garak/PyRIT, MISP/OpenCTI, TheHive, Shuffle.

## Scan Intelligence Centre
Registry · scope & schedule · coverage vs eligible assets · health · gaps (unscanned = blind spot finding) · rescan-for-verification API · scan authorisation allowlist.

## To complete for DRAFT
Field-level mapping per connector · dedup fingerprint rules · error/DLQ handling.
