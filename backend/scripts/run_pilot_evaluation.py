#!/usr/bin/env python3
"""Run deterministic P-8 pilot gates and emit a machine-readable report."""

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))


def run_evaluation(read_samples: int, normalization_events: int) -> dict:
    if read_samples < 3:
        raise ValueError("read_samples must be at least 3")
    if normalization_events < 3:
        raise ValueError("normalization_events must be at least 3")

    with tempfile.TemporaryDirectory(prefix="cybersentinel-pilot-") as temp_dir:
        db_path = Path(temp_dir) / "pilot.db"
        os.environ["CS_DATABASE_URL"] = f"sqlite:///{db_path}"

        from fastapi.testclient import TestClient

        from app.connectors.service import parse_connector_payload
        from app.main import app
        from app.ops.pilot_evaluation import evaluate_pilot_metrics, percentile

        with TestClient(app) as client:
            token_response = client.post("/api/v1/auth/token", json={"user_id": "usr-apex-soc"})
            token_response.raise_for_status()
            headers = {"Authorization": f"Bearer {token_response.json()['access_token']}"}

            read_paths = (
                "/api/v1/findings",
                "/api/v1/graph/overview",
                "/api/v1/governance/overview",
            )
            read_durations_ms: list[float] = []
            for index in range(read_samples):
                started = time.perf_counter()
                response = client.get(read_paths[index % len(read_paths)], headers=headers)
                response.raise_for_status()
                read_durations_ms.append((time.perf_counter() - started) * 1000)

            templates = (
                (
                    "trivy",
                    {
                        "asset_id": "ast-upi-recon-worker",
                        "VulnerabilityID": "CVE-2026-41000",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.1.2",
                        "FixedVersion": "3.1.7",
                        "Severity": "HIGH",
                        "Target": "upi-recon-worker:latest",
                    },
                ),
                (
                    "wazuh",
                    {
                        "asset_id": "ast-edge-vpn-gw01",
                        "agent": {"name": "mum-dmz-vpn-gw-01"},
                        "rule": {"id": "100991", "level": 10, "description": "SSH anomaly"},
                    },
                ),
                (
                    "prowler",
                    {
                        "asset_id": "ast-prod-upi-s3",
                        "CheckID": "s3_bucket_public_access",
                        "CheckTitle": "S3 public access control failed",
                        "ResourceId": "arn:aws:s3:::apex-pilot-bucket",
                        "Severity": "HIGH",
                    },
                ),
            )
            normalization_started = time.perf_counter()
            for index in range(normalization_events):
                connector, payload = templates[index % len(templates)]
                parse_connector_payload(connector, payload)
            normalization_seconds = time.perf_counter() - normalization_started

            triage_payload = {
                "asset_id": "ast-upi-recon-worker",
                "VulnerabilityID": "CVE-2026-49991",
                "PkgName": "pilot-eval-lib",
                "InstalledVersion": "1.0.0",
                "FixedVersion": "1.0.1",
                "Severity": "CRITICAL",
                "Target": "pilot-evaluation:latest",
                "Title": "Pilot evaluation visibility probe",
            }
            triage_started = time.perf_counter()
            created = client.post("/api/v1/ingest/trivy", json=triage_payload, headers=headers)
            created.raise_for_status()
            finding_id = created.json()["finding_id"]
            visible = client.get(f"/api/v1/findings/{finding_id}", headers=headers)
            visible.raise_for_status()
            triage_visibility_seconds = time.perf_counter() - triage_started

            ops = client.get("/api/v1/ops/status", headers=headers)
            ops.raise_for_status()
            required_headers = {
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "permissions-policy",
                "strict-transport-security",
            }
            metrics: dict[str, float | bool] = {
                "read_p95_ms": round(percentile(read_durations_ms, 95), 3),
                "normalization_component_eps": round(normalization_events / normalization_seconds, 1),
                "triage_visibility_seconds": round(triage_visibility_seconds, 4),
                "security_headers_complete": required_headers.issubset(set(ops.headers.keys())),
                "audit_chain_valid": bool(ops.json()["audit_chain_valid"]),
                "degraded_mode_ready": bool(ops.json()["degraded_mode_ready"]),
            }
            report = evaluate_pilot_metrics(metrics)
            report["measurements"] = {
                "read_samples": read_samples,
                "normalization_events": normalization_events,
                **metrics,
            }
            return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CyberSentinel P-8 pilot evaluation gates")
    parser.add_argument("--read-samples", type=int, default=60)
    parser.add_argument("--normalization-events", type=int, default=3000)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    report = run_evaluation(args.read_samples, args.normalization_events)
    rendered = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(f"{rendered}\n", encoding="utf-8")
    print(rendered)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
