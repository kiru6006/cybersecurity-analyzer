# DOC-09 Scanner & Enterprise Connectors

Status: DRAFT · Owner: Sr Python Engineer · Trace: `cyber-spec.md` §6, §16–17, `3.md` §2.5, ADR-004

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

## Deduplication & DLQ Rules
- **Dedup Fingerprint:** `sha256(tenant_id | asset_canonical_id | rule_or_cve_id | location_key)`. Repeat hits increment `occurrence_count` and update `last_seen` without spawning duplicate tickets.
- **Failure Handling:** Schema/mapping errors route raw payload + error trace to `dlq:{connector}` and increment `sync_errors` counter visible in Scan Intelligence Centre.
