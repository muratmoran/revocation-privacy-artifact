#!/usr/bin/env python3
"""Audit prospective three-stack presentation replication plans and result."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.check_pilot_run import audit_run


STACKS = ("edc", "spruceid", "procivis")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve(project: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else project / path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if (args.result_root is None) != (args.summary is None):
        raise SystemExit("--result-root and --summary must be supplied together")
    project = Path(__file__).resolve().parents[2]
    index_path = args.plan_root / "index.json"
    if sha256(index_path) != (args.plan_root / "index.json.sha256").read_text().split()[0]:
        raise SystemExit("prospective plan index digest mismatch")

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    public = serialization.load_pem_public_key(
        (args.plan_root / "index-public-key.pem").read_bytes()
    )
    if not isinstance(public, Ed25519PublicKey):
        raise SystemExit("prospective plan index key is not Ed25519")
    public.verify((args.plan_root / "index.ed25519").read_bytes(), index_path.read_bytes())
    index = json.loads(index_path.read_text())
    if (
        index["stacks"] != list(STACKS)
        or int(index["runs_per_stack"]) != 12
        or int(index["new_signed_manifests"]) != 36
        or int(index["total_windows"]) != 1296
    ):
        raise SystemExit("unexpected prospective design")
    if index["schedule_pairing_across_stacks"] or index["prior_runs_included"]:
        raise SystemExit("prospective plan does not contain fresh independent schedules")
    decision = index["predeclared_analysis"]
    if float(decision["replication_bound"]) != 0.30:
        raise SystemExit("unexpected prospective replication bound")
    if (
        float(decision["freshness_bound_seconds"]) != 6.0
        or float(decision["freshness_sentinels"]["maximum_refresh_delay_seconds"]) != 6.0
        or float(decision["freshness_bound_seconds"])
        != float(decision["freshness_sentinels"]["maximum_refresh_delay_seconds"])
    ):
        raise SystemExit("inconsistent prospective freshness bound")
    if decision["family_rule"] != "intersection across all three stacks; no pooling or substitution":
        raise SystemExit("unexpected prospective family rule")
    for name, value in index["source_paths"].items():
        path = resolve(project, value)
        if sha256(path) != index["source_sha256"][name]:
            raise SystemExit(f"stale prospective source binding: {name}")

    power_path = resolve(project, index["power_plan"]["path"])
    if sha256(power_path) != index["power_plan"]["sha256"]:
        raise SystemExit("prospective power-plan binding mismatch")
    power = json.loads(power_path.read_text())
    if int(power["selected_independent_runs_per_stack"]) != 12:
        raise SystemExit("prospective power plan no longer selects 12 runs")
    with tempfile.TemporaryDirectory(prefix="prospective-presentation-power-audit.") as temporary:
        regenerated_power = Path(temporary) / "power.json"
        subprocess.run(
            [
                sys.executable,
                str(resolve(project, index["source_paths"]["power_planner"])),
                "--fixed-reference-result",
                power["fixed_reference_basis"]["path"],
                "--output",
                str(regenerated_power),
            ],
            check=True,
            cwd=project,
            stdout=subprocess.DEVNULL,
        )
        if regenerated_power.read_bytes() != power_path.read_bytes():
            raise SystemExit("prospective power plan is not reproducible")

    seeds: set[str] = set()
    run_ids: set[str] = set()
    schedulers: set[str] = set()
    ground_truth: set[str] = set()
    manifests = 0
    for binding in index["runs"]:
        for stack in STACKS:
            record = binding["plans"][stack]
            manifest_path = args.plan_root / record["manifest"]
            if sha256(manifest_path) != record["manifest_sha256"]:
                raise SystemExit(f"prospective manifest binding mismatch: {manifest_path}")
            audit = audit_run(manifest_path=manifest_path)
            if not audit["manifest_signature_valid"]:
                raise SystemExit(f"unsigned prospective manifest: {manifest_path}")
            manifest = json.loads(manifest_path.read_text())
            if manifest["implementation"] != stack or manifest["run_id"] != record["run_id"]:
                raise SystemExit(f"prospective manifest identity mismatch: {manifest_path}")
            if manifest["artifacts"]["ground_truth"]["sha256"] != record["ground_truth_sha256"]:
                raise SystemExit(f"prospective ground-truth binding mismatch: {manifest_path}")
            if manifest["artifacts"]["scheduler"]["sha256"] != record["scheduler_sha256"]:
                raise SystemExit(f"prospective scheduler binding mismatch: {manifest_path}")
            for value, seen, label in (
                (record["master_seed_hex"], seeds, "master seed"),
                (record["run_id"], run_ids, "run id"),
                (record["scheduler_sha256"], schedulers, "scheduler"),
                (record["ground_truth_sha256"], ground_truth, "ground truth"),
            ):
                if value in seen:
                    raise SystemExit(f"prospective {label} reused across stack-runs")
                seen.add(value)
            manifests += 1
    if manifests != 36:
        raise SystemExit("incomplete prospective manifest set")

    result_checked = False
    summary_digest = None
    if args.result_root is not None and args.summary is not None:
        analyzer = resolve(project, index["source_paths"]["aggregate_analyzer"])
        stored = json.loads(args.summary.read_text())
        if stored.get("source_sha256") != sha256(analyzer):
            raise SystemExit("stored prospective result has stale analyzer hash")
        with tempfile.TemporaryDirectory(prefix="prospective-presentation-result-audit.") as temporary:
            regenerated = Path(temporary) / "summary.json"
            subprocess.run(
                [
                    sys.executable,
                    str(analyzer),
                    "--plan-root",
                    str(args.plan_root),
                    "--result-root",
                    str(args.result_root),
                    "--output",
                    str(regenerated),
                ],
                check=True,
                cwd=project,
                stdout=subprocess.DEVNULL,
            )
            if regenerated.read_bytes() != args.summary.read_bytes():
                raise SystemExit("stored prospective result is not byte-reproducible")
        sidecar = args.summary.with_suffix(".json.sha256")
        if not sidecar.is_file() or sidecar.read_text().split()[0] != sha256(args.summary):
            raise SystemExit("stored prospective summary sidecar mismatch")
        result_checked = True
        summary_digest = sha256(args.summary)
    print(
        json.dumps(
            {
                "schema": "vc-unlinkability.prospective-cross-stack-presentation-audit/v1",
                "ok": True,
                "signed_manifests": manifests,
                "independent_schedule_seeds": len(seeds),
                "power_plan_reproduced": True,
                "plan_index_sha256": sha256(index_path),
                "result_reproduced": result_checked,
                "result_summary_sha256": summary_digest,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
