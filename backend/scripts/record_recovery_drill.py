#!/usr/bin/env python3
"""Create a normalized P8-07 recovery report from observed staging timestamps."""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path


def parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Recovery timestamps must include a timezone")
    return parsed.astimezone(UTC)


def main() -> int:
    parser = argparse.ArgumentParser(description="Record CyberSentinel staging recovery evidence")
    parser.add_argument("--drill-id", required=True)
    parser.add_argument("--incident-started-at", required=True)
    parser.add_argument("--latest-recovered-record-at", required=True)
    parser.add_argument("--service-restored-at", required=True)
    parser.add_argument("--backup-reference", required=True)
    parser.add_argument("--restore-log-reference", required=True)
    parser.add_argument("--restore-integrity-valid", action="store_true")
    parser.add_argument("--audit-chain-valid", action="store_true")
    parser.add_argument("--backup-encrypted", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    incident_started = parse_timestamp(args.incident_started_at)
    latest_recovered = parse_timestamp(args.latest_recovered_record_at)
    service_restored = parse_timestamp(args.service_restored_at)
    if latest_recovered > incident_started:
        raise ValueError("latest recovered record cannot be newer than the incident start")
    if service_restored < incident_started:
        raise ValueError("service restore cannot precede the incident start")

    report = {
        "environment": "staging",
        "drill_id": args.drill_id,
        "incident_started_at": incident_started.isoformat(),
        "latest_recovered_record_at": latest_recovered.isoformat(),
        "service_restored_at": service_restored.isoformat(),
        "rpo_minutes": round((incident_started - latest_recovered).total_seconds() / 60, 3),
        "rto_minutes": round((service_restored - incident_started).total_seconds() / 60, 3),
        "restore_integrity_valid": args.restore_integrity_valid,
        "audit_chain_valid": args.audit_chain_valid,
        "backup_encrypted": args.backup_encrypted,
        "backup_reference": args.backup_reference,
        "restore_log_reference": args.restore_log_reference,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(f"{json.dumps(report, indent=2)}\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
