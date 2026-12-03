#!/usr/bin/env python3
"""Execute slices of the signed EDC cache-validity crossover."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def load_plan(project_root: Path, plan_root: Path) -> dict[str, Any]:
    path = plan_root / "study-plan.json"
    plan = json.loads(path.read_text())
    if plan.get("classification") != "prospectively-frozen-same-stack-cache-crossover-plan":
        raise SystemExit("unexpected crossover plan classification")
    public = serialization.load_pem_public_key((plan_root / plan["integrity"]["public_key_path"]).read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise SystemExit("crossover plan key is not Ed25519")
    public.verify((plan_root / plan["integrity"]["signature_path"]).read_bytes(), path.read_bytes())
    for descriptor in plan["source_sha256"].values():
        source = project_root / descriptor["path"]
        if sha256(source) != descriptor["sha256"]:
            raise SystemExit(f"source changed after freeze: {source}")
    return plan


def flatten(plan: dict[str, Any]) -> list[dict[str, Any]]:
    jobs = []
    for pair in plan["pairs"]:
        by_validity = {arm["cache_validity_ms"]: arm for arm in pair["arms"]}
        for validity in pair["execution_order_cache_validity_ms"]:
            jobs.append({**pair, **by_validity[validity]})
    return jobs


def validate_existing(path: Path, origin: Path, job: dict[str, Any], plan: dict[str, Any]) -> None:
    report = json.loads(path.read_text())
    design = plan["design"]
    if report.get("result") != "completed-calibration":
        raise SystemExit(f"incomplete retained execution: {path}")
    if report["schedule"]["seed"] != job["schedule_seed"]:
        raise SystemExit(f"schedule seed mismatch: {path}")
    if report["cache"]["configured_validity_ms"] != job["cache_validity_ms"]:
        raise SystemExit(f"cache validity mismatch: {path}")
    if report["schedule"]["trials"] != design["trials_per_arm"]:
        raise SystemExit(f"trial count mismatch: {path}")
    if report["origin"]["observer_view_sha256"] != sha256(origin):
        raise SystemExit(f"origin hash mismatch: {origin}")
    for key in ("native_shell", "native_trial_runner", "admission_adapter", "controlled_origin"):
        raw_name = {
            "native_shell": "pilot_shell",
            "native_trial_runner": "pilot_runner",
            "admission_adapter": "admission_adapter",
            "controlled_origin": "controlled_origin",
        }[key]
        if report["source_sha256"][raw_name] != plan["source_sha256"][key]["sha256"]:
            raise SystemExit(f"raw source provenance mismatch: {path} {key}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path, required=True)
    parser.add_argument("--start", type=int, default=1, help="one-based flattened execution ordinal")
    parser.add_argument("--count", type=int)
    parser.add_argument("--skip-prepare", action="store_true")
    args = parser.parse_args()
    project_root = args.project_root.resolve()
    plan = load_plan(project_root, args.plan_root)
    jobs = flatten(plan)
    if args.start < 1 or args.start > len(jobs):
        raise SystemExit("--start is outside the execution plan")
    selected = jobs[args.start - 1:]
    if args.count is not None:
        if args.count < 1:
            raise SystemExit("--count must be positive")
        selected = selected[:args.count]
    adapter = project_root / "experiments/implementations/edc"
    if not args.skip_prepare:
        subprocess.run([str(adapter / "prepare.sh")], check=True)
    args.result_root.mkdir(parents=True, exist_ok=True)
    ledger = args.result_root / "acquisition-ledger.jsonl"
    design = plan["design"]
    for job in selected:
        analysis = args.result_root / job["result_path"]
        origin = args.result_root / job["origin_path"]
        if analysis.is_file() or origin.is_file():
            if not (analysis.is_file() and origin.is_file()):
                raise SystemExit(f"partial existing cell: {analysis.parent}")
            validate_existing(analysis, origin, job, plan)
            print(f"verified existing {analysis}")
            continue
        analysis.parent.mkdir(parents=True, exist_ok=False)
        log = analysis.parent / "runner.log"
        environment = os.environ.copy()
        environment.update({
            "PYTHONDONTWRITEBYTECODE": "1",
            "EDC_PILOT_SKIP_PREPARE": "1",
            "EDC_PILOT_CACHE_MS": str(job["cache_validity_ms"]),
            "EDC_PILOT_TRIALS": str(design["trials_per_arm"]),
            "EDC_PILOT_SEED": job["schedule_seed"],
            "EDC_PILOT_INTERVAL_MS": str(design["trial_interval_ms"]),
            "EDC_PILOT_SETTLE_MS": str(design["settle_ms"]),
            "EDC_PILOT_ORIGIN_CACHE_CONTROL": design["origin_cache_control"],
            "EDC_PILOT_OUTPUT": str(analysis.resolve()),
            "EDC_PILOT_ORIGIN_OUTPUT": str(origin.resolve()),
        })
        started = utc_now()
        with log.open("wb") as handle:
            completed = subprocess.run(
                [str(adapter / "tests/run-randomized-pilot.sh")],
                cwd=project_root,
                env=environment,
                stdout=handle,
                stderr=subprocess.STDOUT,
            )
        record = {
            "schema": "vc-unlinkability.edc-cache-crossover-acquisition/v1",
            "pair_ordinal": job["ordinal"],
            "pair_id": job["pair_id"],
            "cache_validity_ms": job["cache_validity_ms"],
            "schedule_seed": job["schedule_seed"],
            "started_at": started,
            "completed_at": utc_now(),
            "return_code": completed.returncode,
            "log": {"path": str(log.relative_to(args.result_root)), "sha256": sha256(log)},
        }
        with ledger.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        if completed.returncode:
            print(log.read_text(errors="replace")[-12000:], file=sys.stderr)
            raise SystemExit(f"crossover execution failed: {analysis.parent}")
        validate_existing(analysis, origin, job, plan)
        (analysis.parent / "completion.json").write_text(json.dumps({
            **record,
            "analysis_sha256": sha256(analysis),
            "origin_sha256": sha256(origin),
        }, indent=2, sort_keys=True) + "\n")
        print(f"completed pair {job['ordinal']:03d} cache={job['cache_validity_ms']}ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
