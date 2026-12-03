#!/usr/bin/env python3
"""Freeze clean revision-4 plans with the causal refresh rule predeclared."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def relative(project: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(project))
    except ValueError:
        return str(path.resolve())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--power-plan", type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    revision_3_generator = Path(__file__).with_name(
        "freeze_prospective_cross_stack_presentation_plans_v3.py"
    )
    subprocess.run(
        [
            sys.executable,
            str(revision_3_generator),
            "--output",
            str(args.output),
            "--signing-key",
            str(args.signing_key),
            "--power-plan",
            str(args.power_plan),
        ],
        cwd=project,
        check=True,
        stdout=subprocess.DEVNULL,
    )

    index_path = args.output / "index.json"
    index = json.loads(index_path.read_text())
    replacements = {
        "plan_generator": Path(__file__),
        "plan_generator_revision_3": revision_3_generator,
        "checker": Path(__file__).with_name(
            "check_prospective_cross_stack_presentation_v4.py"
        ),
        "checker_revision_3": Path(__file__).with_name(
            "check_prospective_cross_stack_presentation_v3.py"
        ),
        "batch_runner": Path(__file__).with_name(
            "run_prospective_cross_stack_presentation_batch_v4.py"
        ),
        "batch_runner_revision_3": Path(__file__).with_name(
            "run_prospective_cross_stack_presentation_batch_v3.py"
        ),
        "aggregate_analyzer": Path(__file__).with_name(
            "analyze_prospective_cross_stack_presentation_v4.py"
        ),
        "aggregate_analyzer_primitives": Path(__file__).with_name(
            "analyze_prospective_cross_stack_presentation.py"
        ),
        "causal_refresh_analysis": Path(__file__).with_name(
            "analyze_cross_stack_presentation_robustness_causal_v2.py"
        ),
    }
    missing = [str(path) for path in replacements.values() if not path.is_file()]
    if missing:
        raise SystemExit("missing revision-4 source: " + ", ".join(missing))
    for name, path in replacements.items():
        index["source_paths"][name] = relative(project, path)
        index["source_sha256"][name] = sha256(path)

    index["schema"] = "vc-unlinkability.prospective-cross-stack-presentation-plan-set/v3"
    index["plan_revision"] = 4
    index["classification"] = (
        "signed-frozen-clean-prospective-causal-boundary-three-stack-replication-plans-not-results"
    )
    index["supersedes"] = [
        {
            "revision": 1,
            "reason": "plan/analyzer freshness-bound schema mismatch before aggregation",
            "signed_index_sha256": "0bd625e6e2f97d4cdb9b7aac0c4c06b0284d7a5b0747f3829011f766d67e4221",
        },
        {
            "revision": 2,
            "reason": "scheduler completion race detected by SpruceID run-4 admission gate",
            "signed_index_sha256": "42126819b458a62b73f8a9fb220c69256ce2a6f99aa6627bc573319d56ac6814",
        },
        {
            "revision": 3,
            "reason": "completion-time refresh predicate was causally ambiguous for a transition-straddling request",
            "signed_index_sha256": "ee9714b6af42a46d2662cba54bbc6e532d3f704ac8e6596ca665c161401efaa9",
        },
    ]
    index["predeclared_analysis"]["refresh_linearization_rule"] = {
        "qualifying_request": "scheduled tick with started_epoch_seconds >= revoked transition",
        "refresh_effective_time": "qualifying tick completed_epoch_seconds",
        "straddling_request": "not a post-transition refresh",
        "delay_seconds": "qualifying tick completed_epoch_seconds - revoked transition",
        "post_refresh_presentation": "action_started_epoch >= refresh effective time",
    }
    index["revision_4_change_control"] = {
        "analysis_rule_changed": True,
        "change": "predeclare request-start causal eligibility for the refresh tick",
        "outcomes_available_at_freeze": False,
        "new_independent_schedules_required": True,
        "sample_size_changed": False,
        "recall_threshold_changed": False,
        "freshness_threshold_changed": False,
        "family_rule_changed": False,
        "transport_profile_changed": False,
        "acquisition_sources_changed": False,
    }
    index["claim_boundary"] = (
        "The causal refresh rule, all 36 independent schedules, sources, thresholds, and "
        "the three-stack intersection decision are signed before collection. This can support "
        "a clean controlled-localhost prospective replication. It is not an equivalence test, "
        "native-product result, packet-loss experiment, Internet/mobile estimate, global-observer "
        "guarantee, or general unlinkability claim."
    )

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(args.signing_key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("--signing-key must be Ed25519")
    encoded = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode()
    index_path.write_bytes(encoded)
    (args.output / "index.ed25519").write_bytes(key.sign(encoded))
    digest = hashlib.sha256(encoded).hexdigest()
    (args.output / "index.json.sha256").write_text(f"{digest}  index.json\n")
    print(
        json.dumps(
            {
                "classification": index["classification"],
                "plan_revision": 4,
                "signed_index_sha256": digest,
                "signed_manifests": index["new_signed_manifests"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

