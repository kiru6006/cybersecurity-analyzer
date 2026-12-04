#!/usr/bin/env python3
"""Deterministic Synthetic Banking Enterprise Dataset Generator (DOC-16).

Generates the full reference banking topology:
- 5 Business Units (Retail, Corporate, Payments, Treasury, Shared IT)
- 10 Banking Applications
- 40 Engineering & Security Teams
- 500 Enterprise Assets (exact 5% = 25 unowned blind-spot assets)
- 1,000 Identities (880 human employees/contractors + 120 service accounts)
- Native Wazuh, Trivy, and Prowler scanner event bundles + AI ground-truth labels
"""

import argparse
import json
import random
from pathlib import Path

BUSINESS_UNITS = [
    {"id": "bu-retail", "name": "Retail Banking", "tier": "tier_0"},
    {"id": "bu-corporate", "name": "Corporate & Wholesale Banking", "tier": "tier_1"},
    {"id": "bu-payments", "name": "Digital Payments & UPI", "tier": "tier_0"},
    {"id": "bu-treasury", "name": "Treasury & RTGS Markets", "tier": "tier_0"},
    {"id": "bu-shared-it", "name": "Shared Cloud & Core IT", "tier": "tier_1"},
]

APPLICATIONS = [
    ("app-netbank", "Retail NetBanking Portal", "bu-retail"),
    ("app-mobile-api", "Apex Mobile Banking API", "bu-retail"),
    ("app-upi-switch", "Real-Time UPI Settlement Switch", "bu-payments"),
    ("app-card-mgmt", "Card Tokenisation & Issuance", "bu-payments"),
    ("app-cbs-adapter", "Core Banking ISO-8583 Adapter", "bu-corporate"),
    ("app-los", "Corporate Loan Origination", "bu-corporate"),
    ("app-rtgs", "RTGS & SWIFT Treasury Gateway", "bu-treasury"),
    ("app-crm", "Wealth & Branch CRM", "bu-retail"),
    ("app-datalake", "Regulated KYC & AML Data Lake", "bu-shared-it"),
    ("app-hrms", "Enterprise Workforce Portal", "bu-shared-it"),
]

ASSET_TYPES = ["cloud_storage", "microservice_repo", "kubernetes_node", "database", "network_appliance", "compute_vm"]
DATA_CLASSES = ["payment_pii", "financial_restricted", "pii", "confidential", "internal"]


def generate_banking_enterprise(seed: int = 2026) -> dict:
    rng = random.Random(seed)

    teams = [
        {
            "id": f"team-bank-{i:02d}",
            "name": f"Squad-{i:02d}-{BUSINESS_UNITS[i % len(BUSINESS_UNITS)]['id'].removeprefix('bu-')}",
            "business_unit_id": BUSINESS_UNITS[i % len(BUSINESS_UNITS)]["id"],
        }
        for i in range(1, 41)
    ]

    assets: list[dict] = []
    for idx in range(1, 501):
        app_id, app_name, bu_id = APPLICATIONS[idx % len(APPLICATIONS)]
        # Exact 5% (25 of 500) unowned assets per DOC-16
        unowned = idx <= 25
        owner_team = None if unowned else teams[idx % len(teams)]["id"]
        assets.append(
            {
                "id": f"ast-bank-{idx:04d}",
                "name": f"prod-{app_id.removeprefix('app-')}-node-{idx:04d}",
                "application_id": app_id,
                "business_service": app_name,
                "business_unit_id": bu_id,
                "asset_type": ASSET_TYPES[idx % len(ASSET_TYPES)],
                "owner_team_id": owner_team,
                "internet_exposed": (idx % 7 == 0),
                "data_classification": DATA_CLASSES[idx % len(DATA_CLASSES)],
            }
        )

    identities: list[dict] = []
    for idx in range(1, 1001):
        is_service = idx <= 120  # Exact 120 service accounts per DOC-16
        team = teams[idx % len(teams)]
        identities.append(
            {
                "id": f"idn-bank-{idx:04d}",
                "principal": f"svc-app-{idx:03d}@apexbank.in" if is_service else f"emp.{idx:04d}@apexbank.in",
                "kind": "service_account" if is_service else "human",
                "team_id": team["id"],
                "mfa_enrolled": not is_service and (idx % 19 != 0),
                "departed": idx == 999,  # 1 departed employee owner scenario
            }
        )

    scanner_bundles = {
        "trivy": [
            {
                "asset_id": assets[rng.randint(0, 499)]["id"],
                "VulnerabilityID": "CVE-2025-31002" if i % 10 == 0 else f"CVE-2026-{10000 + i}",
                "PkgName": "auth-codec" if i % 10 == 0 else "libcrypto",
                "InstalledVersion": "4.7.0",
                "FixedVersion": "4.8.2",
                "Severity": "CRITICAL" if i % 10 == 0 else "MEDIUM",
            }
            for i in range(40)
        ],
        "prowler": [
            {
                "asset_id": assets[rng.randint(0, 499)]["id"],
                "CheckID": "s3_bucket_public_access",
                "CheckTitle": "S3 Bucket blocks public ACL and policy access",
                "ResourceId": f"arn:aws:s3:::apex-bucket-{i:03d}",
                "Severity": "CRITICAL" if i % 8 == 0 else "HIGH",
            }
            for i in range(30)
        ],
        "wazuh": [
            {
                "asset_id": assets[rng.randint(0, 499)]["id"],
                "agent": {"name": f"agent-{i:03d}"},
                "rule": {
                    "id": "100412",
                    "level": 13 if i % 12 == 0 else 7,
                    "description": "MFA push fatigue burst detected" if i % 12 == 0 else "SSH auth failure",
                    "mitre": {"id": ["T1621"]},
                },
            }
            for i in range(30)
        ],
    }

    return {
        "seed": seed,
        "summary": {
            "business_units": len(BUSINESS_UNITS),
            "applications": len(APPLICATIONS),
            "teams": len(teams),
            "assets": len(assets),
            "unowned_assets": sum(1 for a in assets if a["owner_team_id"] is None),
            "identities": len(identities),
            "service_accounts": sum(1 for i in identities if i["kind"] == "service_account"),
            "departed_identities": sum(1 for i in identities if i["departed"]),
        },
        "business_units": BUSINESS_UNITS,
        "applications": [{"id": a[0], "name": a[1], "business_unit_id": a[2]} for a in APPLICATIONS],
        "teams": teams,
        "assets": assets,
        "identities": identities,
        "scanner_bundles": scanner_bundles,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic banking enterprise dataset (DOC-16)")
    parser.add_argument("--out", type=Path, default=Path("banking_enterprise_seed.json"))
    args = parser.parse_args()
    data = generate_banking_enterprise()
    args.out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(data["summary"], indent=2))


if __name__ == "__main__":
    main()
