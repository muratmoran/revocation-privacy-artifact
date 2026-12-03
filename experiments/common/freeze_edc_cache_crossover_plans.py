#!/usr/bin/env python3
"""Freeze and sign a prospective paired EDC cache-validity crossover."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import random
import secrets
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


PAIRS = 30
ARMS = (1, 3000)
MASTER_SEED = "edc-cache-crossover-prospective-v1"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(value, indent=2, sort_keys=True).encode() + b"\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    args = parser.parse_args()
    if args.output_root.exists() and any(args.output_root.iterdir()):
        raise SystemExit(f"refusing to overwrite non-empty plan root: {args.output_root}")
    key = serialization.load_pem_private_key(args.signing_key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("--signing-key must be Ed25519")
    sources = {
        "freezer": "experiments/common/freeze_edc_cache_crossover_plans.py",
        "batch_runner": "experiments/common/run_edc_cache_crossover_batch.py",
        "analyzer": "experiments/common/analyze_edc_cache_crossover.py",
        "checker": "experiments/common/check_edc_cache_crossover.py",
        "native_shell": "experiments/implementations/edc/tests/run-randomized-pilot.sh",
        "native_trial_runner": "experiments/implementations/edc/tests/run-randomized-pilot.py",
        "admission_adapter": "experiments/implementations/edc/runner/src/main/java/org/vcunlinkability/edc/AdmissionAdapter.java",
        "fixture_generator": "experiments/implementations/edc/tests/make-fixtures.py",
        "controlled_origin": "experiments/common/status_origin.py",
    }
    source_records = {
        name: {"path": path, "sha256": sha256(args.project_root / path)}
        for name, path in sources.items()
    }
    rng = random.Random(MASTER_SEED)
    pairs = []
    used_seeds: set[str] = set()
    for ordinal in range(1, PAIRS + 1):
        seed = f"edc-cache-crossover-{ordinal:03d}-{rng.getrandbits(128):032x}"
        if seed in used_seeds:
            raise SystemExit("duplicate schedule seed")
        used_seeds.add(seed)
        order = list(ARMS)
        rng.shuffle(order)
        pairs.append({
            "ordinal": ordinal,
            "pair_id": str(uuid.UUID(int=rng.getrandbits(128))),
            "schedule_seed": seed,
            "execution_order_cache_validity_ms": order,
            "arms": [
                {
                    "cache_validity_ms": validity,
                    "result_path": f"pair-{ordinal:03d}/cache-{validity}/analysis.json",
                    "origin_path": f"pair-{ordinal:03d}/cache-{validity}/origin.jsonl",
                }
                for validity in ARMS
            ],
        })
    study = {
        "schema": "vc-unlinkability.edc-cache-crossover-plan/v1",
        "classification": "prospectively-frozen-same-stack-cache-crossover-plan",
        "implementation": "eclipse-edc-native-validation-service",
        "upstream_commit": "311eb8621ea1a0c7b71fb18d978f73ab8fc412d6",
        "design": {
            "independent_schedule_pairs": PAIRS,
            "cache_validity_ms": list(ARMS),
            "trials_per_arm": 12,
            "conditions_per_arm": {
                "presentation_status": 4,
                "presentation_no_status": 4,
                "null": 4,
            },
            "trial_interval_ms": 500,
            "settle_ms": 75,
            "origin_cache_control": "public, max-age=0, must-revalidate",
            "pairing": "identical randomized condition schedule within pair; fresh native process and fixtures per arm",
            "order_control": "cache-arm execution order independently randomized within every pair",
            "transport": "plaintext controlled localhost origin; origin-confirmed events",
        },
        "primary_endpoint": {
            "estimand": "paired mean difference q_1ms-q_3000ms in status-presentation windows containing at least one origin GET",
            "minimum_mean_reduction": 0.25,
            "decision": "lower endpoint of the two-sided 95% nonparametric paired-cluster bootstrap interval exceeds 0.25",
            "bootstrap_replicates": 100000,
            "family": "single primary endpoint",
        },
        "secondary_endpoints": {
            "background_boundary": "report b per arm and fetch-conditioned posterior at the experimental prior; no finite LR interval when b=0",
            "request_multiplicity": "paired mean difference in origin GETs per status presentation",
            "pair_consistency": "number of pairs with q_1ms>q_3000ms",
            "freshness": "not measured in this experiment; requires a signed lifecycle crossover",
        },
        "power_rationale": (
            "The earlier one-seed calibration estimated a 0.50 exposure difference. Thirty independent paired "
            "schedule seeds are retained to estimate the run-cluster distribution and test a deliberately smaller "
            "0.25 minimum effect without treating the four windows within a run as independent replications."
        ),
        "pairs": pairs,
        "source_sha256": source_records,
        "claim_boundary": (
            "Prospective same-stack configuration crossover at the pinned EDC native validation-service boundary. "
            "It isolates configured cache validity for exposure and request multiplicity, but is plaintext localhost, "
            "does not include lifecycle transitions, and is not a product-default, deployed-network, or general "
            "unlinkability experiment."
        ),
        "integrity": {
            "signature_algorithm": "Ed25519",
            "signature_path": "study-plan.ed25519",
            "public_key_path": "study-plan-public-key.pem",
        },
    }
    args.output_root.mkdir(parents=True, exist_ok=True)
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    study["integrity"]["public_key_sha256"] = hashlib.sha256(public).hexdigest()
    encoded = canonical(study)
    (args.output_root / "study-plan.json").write_bytes(encoded)
    (args.output_root / "study-plan.ed25519").write_bytes(key.sign(encoded))
    (args.output_root / "study-plan-public-key.pem").write_bytes(public)
    (args.output_root / "study-plan.json.sha256").write_text(
        hashlib.sha256(encoded).hexdigest() + "  study-plan.json\n"
    )
    print(json.dumps({
        "output": str(args.output_root),
        "pairs": PAIRS,
        "study_plan_sha256": hashlib.sha256(encoded).hexdigest(),
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
