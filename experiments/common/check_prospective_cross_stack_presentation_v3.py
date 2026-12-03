#!/usr/bin/env python3
"""Audit revision-3 invariants, then run the frozen general audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys


EXPECTED_SUPERSEDED = {
    1: "0bd625e6e2f97d4cdb9b7aac0c4c06b0284d7a5b0747f3829011f766d67e4221",
    2: "42126819b458a62b73f8a9fb220c69256ce2a6f99aa6627bc573319d56ac6814",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if (args.result_root is None) != (args.summary is None):
        raise SystemExit("--result-root and --summary must be supplied together")
    index = json.loads((args.plan_root / "index.json").read_text())
    if (
        index.get("schema")
        != "vc-unlinkability.prospective-cross-stack-presentation-plan-set/v2"
        or int(index.get("plan_revision", 0)) != 3
    ):
        raise SystemExit("not a prospective revision-3 plan")
    superseded = {
        int(row["revision"]): row["signed_index_sha256"]
        for row in index.get("supersedes", [])
    }
    if superseded != EXPECTED_SUPERSEDED:
        raise SystemExit("unexpected prospective supersession chain")
    contract = index["scheduler_completion_contract"]
    if (
        contract["scope"] != "SpruceID acquisition only"
        or float(contract["maximum_wait_seconds"]) != 10.0
        or contract["changes_scheduled_offsets"]
        or contract["changes_presentation_schedule"]
        or contract["changes_analysis_rule"]
    ):
        raise SystemExit("unexpected revision-3 scheduler completion contract")
    required_sources = {
        "plan_generator_primitives",
        "checker_primitives",
        "batch_runner_primitives",
        "spruceid_scheduler_completion_wrapper",
    }
    if not required_sources.issubset(index["source_paths"]):
        raise SystemExit("revision-3 source binding is incomplete")

    project = Path(__file__).resolve().parents[2]
    checker = Path(__file__).with_name(
        "check_prospective_cross_stack_presentation.py"
    )
    command = [
        sys.executable,
        str(checker),
        "--plan-root",
        str(args.plan_root),
    ]
    if args.result_root is not None and args.summary is not None:
        command.extend(
            ["--result-root", str(args.result_root), "--summary", str(args.summary)]
        )
    completed = subprocess.run(command, cwd=project, check=True)
    return int(completed.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
