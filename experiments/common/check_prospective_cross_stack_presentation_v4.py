#!/usr/bin/env python3
"""Audit the clean prospective causal-boundary revision-4 plan and result."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys


EXPECTED_SUPERSEDED = {
    1: "0bd625e6e2f97d4cdb9b7aac0c4c06b0284d7a5b0747f3829011f766d67e4221",
    2: "42126819b458a62b73f8a9fb220c69256ce2a6f99aa6627bc573319d56ac6814",
    3: "ee9714b6af42a46d2662cba54bbc6e532d3f704ac8e6596ca665c161401efaa9",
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
        != "vc-unlinkability.prospective-cross-stack-presentation-plan-set/v3"
        or int(index.get("plan_revision", 0)) != 4
    ):
        raise SystemExit("not a prospective revision-4 plan")
    superseded = {
        int(row["revision"]): row["signed_index_sha256"]
        for row in index.get("supersedes", [])
    }
    if superseded != EXPECTED_SUPERSEDED:
        raise SystemExit("unexpected prospective supersession chain")
    rule = index["predeclared_analysis"]["refresh_linearization_rule"]
    if rule != {
        "delay_seconds": "qualifying tick completed_epoch_seconds - revoked transition",
        "post_refresh_presentation": "action_started_epoch >= refresh effective time",
        "qualifying_request": "scheduled tick with started_epoch_seconds >= revoked transition",
        "refresh_effective_time": "qualifying tick completed_epoch_seconds",
        "straddling_request": "not a post-transition refresh",
    }:
        raise SystemExit("unexpected revision-4 causal refresh rule")
    required_sources = {
        "aggregate_analyzer",
        "aggregate_analyzer_primitives",
        "causal_refresh_analysis",
        "plan_generator_revision_3",
        "checker_revision_3",
        "batch_runner_revision_3",
        "spruceid_scheduler_completion_wrapper",
    }
    if not required_sources.issubset(index["source_paths"]):
        raise SystemExit("revision-4 source binding is incomplete")

    project = Path(__file__).resolve().parents[2]
    command = [
        sys.executable,
        str(Path(__file__).with_name("check_prospective_cross_stack_presentation.py")),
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

