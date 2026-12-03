#!/usr/bin/env python3
"""Audit the frozen three-stack scheduled confirmatory plan set."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.check_pilot_run import audit_run


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    index_path = args.root / "index.json"
    digest = (args.root / "index.json.sha256").read_text().split()[0]
    if sha256(index_path) != digest:
        raise SystemExit("index digest mismatch")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    public_bytes = (args.root / "index-public-key.pem").read_bytes()
    public = serialization.load_pem_public_key(public_bytes)
    if not isinstance(public, Ed25519PublicKey):
        raise SystemExit("index public key is not Ed25519")
    public.verify((args.root / "index.ed25519").read_bytes(), index_path.read_bytes())
    index = json.loads(index_path.read_text())
    generator = Path(__file__).with_name("freeze_scheduled_confirmatory_plans.py")
    if index["source_sha256"] != sha256(generator):
        raise SystemExit("stale plan-generator source hash")
    if index["stacks"] != ["spruceid", "edc", "procivis"] or len(index["runs"]) != 70:
        raise SystemExit("unexpected confirmatory plan dimensions")
    seeds = set()
    run_ids = set()
    manifests = 0
    for record in index["runs"]:
        seeds.add(record["master_seed_hex"])
        run_ids.add(record["run_id"])
        ground_truth = set()
        scheduler = set()
        for stack in index["stacks"]:
            manifest_path = args.root / record["plans"][stack]["manifest"]
            if sha256(manifest_path) != record["plans"][stack]["manifest_sha256"]:
                raise SystemExit(f"manifest hash mismatch: {manifest_path}")
            audit = audit_run(manifest_path=manifest_path)
            if not audit["manifest_signature_valid"]:
                raise SystemExit(f"unsigned plan: {manifest_path}")
            manifest = json.loads(manifest_path.read_text())
            if manifest["implementation"] != stack or manifest["run_id"] != record["run_id"]:
                raise SystemExit(f"plan identity mismatch: {manifest_path}")
            ground_truth.add(manifest["artifacts"]["ground_truth"]["sha256"])
            scheduler.add(manifest["artifacts"]["scheduler"]["sha256"])
            manifests += 1
        if ground_truth != {record["ground_truth_sha256"]} or scheduler != {record["scheduler_sha256"]}:
            raise SystemExit(f"matched artifacts diverge in run {record['ordinal']}")
    if len(seeds) != 70 or len(run_ids) != 70 or manifests != 210:
        raise SystemExit("confirmatory seeds, run IDs, or manifest count are not unique/complete")
    report = {
        "schema": "vc-unlinkability.scheduled-confirmatory-plan-audit/v1",
        "ok": True,
        "independent_seeds": len(seeds),
        "matched_run_ids": len(run_ids),
        "signed_manifests": manifests,
        "total_windows": index["total_windows"],
        "pilot_runs_included": index["pilot_runs_included"],
        "index_sha256": sha256(index_path),
        "claim_boundary": "Plan integrity audit only; no confirmatory runs or results are present.",
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
