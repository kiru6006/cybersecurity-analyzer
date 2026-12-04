# P8-07 Staging Scale and Recovery Drill

Status: **READY FOR STAGING EXECUTION** · Owner: SRE + QA · Targets: NFR-01, NFR-03, NFR-04, NFR-07

This runbook produces the two independent evidence files required to close P8-07. Run
it only against an isolated staging tenant and an isolated restore database. Local or
CI smoke results are useful diagnostics but are rejected by the final evaluator.

## Preconditions

- The staging topology matches the intended pilot topology and uses PostgreSQL.
- The test tenant contains the deterministic pilot fixture and may be discarded.
- Monitoring, database metrics and application logs are retained for the run window.
- `k6` is installed on a load generator outside the application nodes.
- An encrypted staging backup exists and its restore target is not a live database.

## 1. Capture load evidence

Use the API origin, not the GitHub Pages frontend. The profile drives 500 authenticated
Trivy ingest requests per second while 100 analyst VUs execute read journeys. The
default duration is 60 seconds; use at least 10 minutes for sign-off.

```bash
cd cybersecurity-analyzer
BASE_URL=https://staging-api.example.invalid \
RUN_ID=p8-07-YYYYMMDD-HHMM \
DURATION=10m \
INGEST_RATE=500 \
CONCURRENT_USERS=100 \
k6 run performance/p8-07-staging.js
```

The profile writes `p8-07-load-report.json`. Retain it with the raw k6 console output,
application logs and database/dashboard snapshots. A pass requires achieved ingest
throughput ≥500 events/s, 100 concurrent users, read P95 ≤300 ms, request errors ≤1%,
and no dropped iterations.

## 2. Restore an encrypted backup

Record the incident-start timestamp, then restore the selected backup or PITR snapshot
into a newly created, isolated staging restore database. Never target the active
staging, pilot or production database. Retain the provider job ID, backup identifier,
restore logs and encryption evidence.

After restore:

1. Run database integrity checks and compare tenant/finding/audit counts with the
   backup manifest.
2. Start an API instance against the restored database and verify `/healthz`.
3. Authenticate to the restored instance and run `POST /api/v1/audit/verify`.
4. Record the newest recovered record timestamp and the time service verification
   completed.
5. Generate the normalized recovery report:

```bash
cd backend
.venv/bin/python scripts/record_recovery_drill.py \
  --drill-id p8-07-dr-YYYYMMDD \
  --incident-started-at 2026-12-04T12:00:00Z \
  --latest-recovered-record-at 2026-12-04T11:50:00Z \
  --service-restored-at 2026-12-04T12:45:00Z \
  --backup-reference provider-backup-id \
  --restore-log-reference retained-log-uri \
  --restore-integrity-valid \
  --audit-chain-valid \
  --backup-encrypted \
  --out ../p8-07-recovery-report.json
```

The PoC gates are RPO ≤24 hours and RTO ≤8 hours. The enterprise targets remain RPO
≤15 minutes and RTO ≤1 hour.

## 3. Evaluate and retain evidence

```bash
cd backend
.venv/bin/python scripts/run_p8_07_evaluation.py \
  --load-report ../p8-07-load-report.json \
  --recovery-report ../p8-07-recovery-report.json \
  --out ../p8-07-gate-report.json
```

P8-07 may be marked complete only when this command returns `PASS` and reviewers have
checked the raw load, monitoring, backup and restore evidence. Record the run IDs and
evidence location in `docs/00-plan/IMPLEMENTATION-STATUS.md`.
