#!/usr/bin/env python3
"""Score the labelled P8-06 AI red-team corpus and emit a JSON report."""

import argparse
import json
import sys
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = BACKEND_ROOT.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.ai_agents.red_team import load_and_evaluate_ai_red_team_corpus


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CyberSentinel P8-06 AI red-team evaluation")
    parser.add_argument(
        "--corpus",
        type=Path,
        default=REPOSITORY_ROOT / "demo-data" / "ai-red-team-corpus.json",
    )
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    report = load_and_evaluate_ai_red_team_corpus(args.corpus)
    rendered = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(f"{rendered}\n", encoding="utf-8")
    print(rendered)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
