#!/usr/bin/env python3
"""Audit the signed EDC cache-crossover plan and completed result."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--plan-root", type=Path, required=True)
    parser.add_argument("--result-root", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    plan_path = args.plan_root / "study-plan.json"
    plan = json.loads(plan_path.read_text())
    if plan.get("classification") != "prospectively-frozen-same-stack-cache-crossover-plan":
        raise SystemExit("unexpected EDC cache-crossover plan classification")
    public_path = args.plan_root / plan["integrity"]["public_key_path"]
    public = serialization.load_pem_public_key(public_path.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise SystemExit("EDC cache-crossover public key is not Ed25519")
    public.verify(
        (args.plan_root / plan["integrity"]["signature_path"]).read_bytes(),
        plan_path.read_bytes(),
    )
    if sha256(public_path) != plan["integrity"]["public_key_sha256"]:
        raise SystemExit("EDC cache-crossover public-key hash mismatch")
    if len(plan["pairs"]) != 30 or len({row["schedule_seed"] for row in plan["pairs"]}) != 30:
        raise SystemExit("EDC cache-crossover seed/pair count mismatch")
    for pair in plan["pairs"]:
        if sorted(pair["execution_order_cache_validity_ms"]) != [1, 3000]:
            raise SystemExit("invalid cache-crossover execution order")
        if sorted(arm["cache_validity_ms"] for arm in pair["arms"]) != [1, 3000]:
            raise SystemExit("invalid cache-crossover arm allocation")
    for descriptor in plan["source_sha256"].values():
        source = args.project_root / descriptor["path"]
        if sha256(source) != descriptor["sha256"]:
            raise SystemExit(f"source changed after cache-crossover freeze: {source}")
    sidecar = plan_path.with_suffix(".json.sha256")
    if sidecar.read_text().split()[0] != sha256(plan_path):
        raise SystemExit("EDC cache-crossover plan sidecar mismatch")
    if (args.result_root is None) != (args.summary is None):
        raise SystemExit("--result-root and --summary must be supplied together")
    output = {
        "schema": "vc-unlinkability.edc-cache-crossover-audit/v1",
        "plan_ok": True,
        "study_plan_sha256": sha256(plan_path),
        "independent_pairs": len(plan["pairs"]),
        "result_ok": False,
    }
    if args.result_root is not None and args.summary is not None:
        summary = json.loads(args.summary.read_text())
        if summary.get("classification") != "completed-prospective-same-stack-cache-crossover-result":
            raise SystemExit("unexpected EDC cache-crossover result classification")
        analyzer = Path(__file__).with_name("analyze_edc_cache_crossover.py")
        if summary["source_sha256"]["analyzer"] != sha256(analyzer):
            raise SystemExit("stale EDC cache-crossover analyzer provenance")
        if summary["inputs"]["study_plan"]["sha256"] != sha256(plan_path):
            raise SystemExit("stale EDC cache-crossover plan provenance")
        with tempfile.TemporaryDirectory(prefix="vcu-edc-cache-crossover.") as temporary:
            reproduced = Path(temporary) / "summary.json"
            subprocess.run([
                sys.executable,
                str(analyzer),
                "--project-root", str(args.project_root),
                "--plan-root", str(args.plan_root),
                "--result-root", str(args.result_root),
                "--output", str(reproduced),
            ], check=True, stdout=subprocess.DEVNULL)
            if reproduced.read_bytes() != args.summary.read_bytes():
                raise SystemExit("EDC cache-crossover result is not byte-reproducible")
        result_sidecar = args.summary.with_suffix(".json.sha256")
        if not result_sidecar.is_file() or result_sidecar.read_text().split()[0] != sha256(args.summary):
            raise SystemExit("EDC cache-crossover result sidecar mismatch")
        output.update({
            "result_ok": True,
            "summary_sha256": sha256(args.summary),
            "primary_decision": summary["primary_result"]["decision"],
        })
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
