#!/usr/bin/env python3
"""Freeze revision-3 plans while preserving earlier generator auditability."""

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
    generator_primitives = Path(__file__).with_name(
        "freeze_prospective_cross_stack_presentation_plans.py"
    )
    subprocess.run(
        [
            sys.executable,
            str(generator_primitives),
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
        "plan_generator_primitives": generator_primitives,
        "checker": Path(__file__).with_name(
            "check_prospective_cross_stack_presentation_v3.py"
        ),
        "checker_primitives": Path(__file__).with_name(
            "check_prospective_cross_stack_presentation.py"
        ),
        "batch_runner": Path(__file__).with_name(
            "run_prospective_cross_stack_presentation_batch_v3.py"
        ),
        "batch_runner_primitives": Path(__file__).with_name(
            "run_prospective_cross_stack_presentation_batch.py"
        ),
        "spruceid_robustness_shell": project
        / "experiments/implementations/spruceid/tests/"
        "run-prospective-scheduled-presentation-robustness-v3.sh",
        "spruceid_robustness_wrapper": project
        / "experiments/implementations/spruceid/tests/"
        "run-prospective-scheduled-presentation-robustness-v3.py",
        "spruceid_scheduler_completion_wrapper": project
        / "experiments/implementations/spruceid/tests/"
        "run-prospective-scheduled-pilot-v3.py",
    }
    missing = [str(path) for path in replacements.values() if not path.is_file()]
    if missing:
        raise SystemExit("missing revision-3 source: " + ", ".join(missing))
    for name, path in replacements.items():
        index["source_paths"][name] = relative(project, path)
        index["source_sha256"][name] = sha256(path)

    index["schema"] = "vc-unlinkability.prospective-cross-stack-presentation-plan-set/v2"
    index["plan_revision"] = 3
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
    ]
    index["scheduler_completion_contract"] = {
        "scope": "SpruceID acquisition only",
        "maximum_wait_seconds": 10.0,
        "condition": "bootstrap plus every scheduler tick declared by the signed manifest is present before admission analysis",
        "changes_scheduled_offsets": False,
        "changes_presentation_schedule": False,
        "changes_analysis_rule": False,
    }
    index["predeclared_analysis"]["acquisition_failure_handling"] = (
        "retain and report every failed pre-admission attempt; never substitute a new plan; "
        "a retry may use the same signed plan only when no outcome was admitted"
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
                "plan_revision": 3,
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
