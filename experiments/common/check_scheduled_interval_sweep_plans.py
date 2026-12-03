#!/usr/bin/env python3
"""Audit the signed paired post-confirmatory scheduled-interval sweep."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.check_pilot_run import audit_run


STACKS = ("spruceid", "edc", "procivis")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_index(directory: Path) -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    index_path = directory / "index.json"
    recorded_digest = (directory / "index.json.sha256").read_text().split()[0]
    if sha256(index_path) != recorded_digest:
        raise SystemExit(f"index digest mismatch: {index_path}")
    public = serialization.load_pem_public_key((directory / "index-public-key.pem").read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise SystemExit(f"index public key is not Ed25519: {directory}")
    public.verify((directory / "index.ed25519").read_bytes(), index_path.read_bytes())
    return json.loads(index_path.read_text())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    root_index = verify_index(args.root)
    generator = Path(__file__).with_name("freeze_scheduled_interval_sweep_plans.py")
    if root_index["source_sha256"] != sha256(generator):
        raise SystemExit("stale root plan-generator source hash")
    if root_index["stacks"] != list(STACKS) or root_index["intervals_seconds"] != [2.0, 10.0]:
        raise SystemExit("unexpected extension stacks or intervals")
    if not root_index["primary_evidence_excluded"]:
        raise SystemExit("primary evidence exclusion is not declared")

    expected_runs = int(root_index["runs_per_interval_per_stack"])
    paired: dict[int, tuple[str, str, str]] = {}
    manifests = 0
    for cell_binding in root_index["cells"]:
        cell_root = args.root / Path(cell_binding["index"]).parent
        if sha256(args.root / cell_binding["index"]) != cell_binding["index_sha256"]:
            raise SystemExit(f"root-to-cell binding mismatch: {cell_binding['cell']}")
        cell = verify_index(cell_root)
        interval = float(cell_binding["scheduled_interval_seconds"])
        if cell["source_sha256"] != sha256(generator):
            raise SystemExit(f"stale cell plan-generator source hash: {cell_binding['cell']}")
        if cell["scheduled_interval_seconds"] != interval or len(cell["runs"]) != expected_runs:
            raise SystemExit(f"unexpected cell dimensions: {cell_binding['cell']}")
        if cell["stacks"] != list(STACKS) or cell["primary_five_second_runs_included"]:
            raise SystemExit(f"invalid cell scope: {cell_binding['cell']}")
        seeds = set()
        run_ids = set()
        for record in cell["runs"]:
            ordinal = int(record["ordinal"])
            seeds.add(record["master_seed_hex"])
            run_ids.add(record["run_id"])
            ground_truth = set()
            scheduler = set()
            for stack in STACKS:
                manifest_path = cell_root / record["plans"][stack]["manifest"]
                if sha256(manifest_path) != record["plans"][stack]["manifest_sha256"]:
                    raise SystemExit(f"manifest hash mismatch: {manifest_path}")
                audit = audit_run(manifest_path=manifest_path)
                if not audit["manifest_signature_valid"]:
                    raise SystemExit(f"unsigned plan: {manifest_path}")
                manifest = json.loads(manifest_path.read_text())
                if manifest["implementation"] != stack or manifest["run_id"] != record["run_id"]:
                    raise SystemExit(f"plan identity mismatch: {manifest_path}")
                if float(manifest["design"]["scheduled_interval_seconds"]) != interval:
                    raise SystemExit(f"plan interval mismatch: {manifest_path}")
                ground_truth.add(manifest["artifacts"]["ground_truth"]["sha256"])
                scheduler.add(manifest["artifacts"]["scheduler"]["sha256"])
                manifests += 1
            if ground_truth != {record["ground_truth_sha256"]} or scheduler != {record["scheduler_sha256"]}:
                raise SystemExit(f"matched artifacts diverge: {cell_binding['cell']} run {ordinal}")
            identity = (record["master_seed_hex"], record["run_id"], record["ground_truth_sha256"])
            if ordinal in paired and paired[ordinal] != identity:
                raise SystemExit(f"cross-interval pairing diverges in run {ordinal}")
            paired[ordinal] = identity
        if len(seeds) != expected_runs or len(run_ids) != expected_runs:
            raise SystemExit(f"seeds or run IDs are not unique: {cell_binding['cell']}")

    expected_manifests = len(root_index["cells"]) * expected_runs * len(STACKS)
    if len(paired) != expected_runs or manifests != expected_manifests:
        raise SystemExit("paired run or manifest count is incomplete")
    report = {
        "schema": "vc-unlinkability.scheduled-interval-extension-plan-audit/v1",
        "ok": True,
        "paired_fresh_seeds": len(paired),
        "interval_cells": len(root_index["cells"]),
        "signed_manifests": manifests,
        "total_planned_windows": sum(
            verify_index(args.root / Path(cell["index"]).parent)["total_windows"]
            for cell in root_index["cells"]
        ),
        "root_index_sha256": sha256(args.root / "index.json"),
        "primary_evidence_excluded": True,
        "claim_boundary": "Plan integrity audit only; no extension runs or results are present.",
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
