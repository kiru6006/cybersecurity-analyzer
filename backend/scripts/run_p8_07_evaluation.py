#!/usr/bin/env python3
"""Evaluate externally captured P8-07 staging load and recovery reports."""

import argparse
import json
import sys
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.ops.scale_recovery import evaluate_scale_recovery_evidence


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate CyberSentinel P8-07 staging evidence")
    parser.add_argument("--load-report", type=Path, required=True)
    parser.add_argument("--recovery-report", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    load_report = json.loads(args.load_report.read_text(encoding="utf-8"))
    recovery_report = json.loads(args.recovery_report.read_text(encoding="utf-8"))
    report = evaluate_scale_recovery_evidence(load_report, recovery_report)
    rendered = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(f"{rendered}\n", encoding="utf-8")
    print(rendered)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
