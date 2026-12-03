#!/usr/bin/env python3
"""Freeze fully prospective independent presentation-robustness plans."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import secrets
import sys
import uuid

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.pilot_plan import write_plan


STACKS = ("edc", "spruceid", "procivis")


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
    if args.output.exists() and any(args.output.iterdir()):
        raise SystemExit(f"refusing to overwrite non-empty directory: {args.output}")
    power = json.loads(args.power_plan.read_text())
    runs_per_stack = int(power["selected_independent_runs_per_stack"])
    if runs_per_stack != 12 or int(power["selected_total_stack_runs"]) != 36:
        raise SystemExit("unexpected prospective replication power plan")

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(args.signing_key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("--signing-key must be Ed25519")
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    project = Path(__file__).resolve().parents[2]
    source_paths = {
        "plan_generator": Path(__file__),
        "power_planner": Path(__file__).with_name(
            "plan_prospective_cross_stack_presentation_power.py"
        ),
        "checker": Path(__file__).with_name(
            "check_prospective_cross_stack_presentation.py"
        ),
        "batch_runner": Path(__file__).with_name(
            "run_prospective_cross_stack_presentation_batch.py"
        ),
        "aggregate_analyzer": Path(__file__).with_name(
            "analyze_prospective_cross_stack_presentation.py"
        ),
        "cross_stack_analysis_primitives": Path(__file__).with_name(
            "analyze_cross_stack_presentation_robustness.py"
        ),
        "localisation_primitives": Path(__file__).with_name(
            "analyze_cross_stack_pilot.py"
        ),
        "edc_robustness_shell": project
        / "experiments/implementations/edc/tests/run-signed-scheduled-presentation-robustness.sh",
        "edc_robustness_wrapper": project
        / "experiments/implementations/edc/tests/run-signed-scheduled-presentation-robustness.py",
        "edc_base_executor": project
        / "experiments/implementations/edc/tests/run-signed-scheduled-pilot.py",
        "edc_base_pilot_shell": project
        / "experiments/implementations/edc/tests/run-signed-scheduled-pilot.sh",
        "edc_fixture_generator": project
        / "experiments/implementations/edc/tests/make-scheduled-fixtures.py",
        "edc_admission_adapter": project
        / "experiments/implementations/edc/runner/src/main/java/org/vcunlinkability/edc/AdmissionAdapter.java",
        "edc_scheduler": Path(__file__).with_name("run_scheduled_retriever_jwt.py"),
        "spruceid_robustness_shell": project
        / "experiments/implementations/spruceid/tests/run-signed-scheduled-presentation-robustness.sh",
        "spruceid_robustness_wrapper": project
        / "experiments/implementations/spruceid/tests/run-signed-scheduled-presentation-robustness.py",
        "spruceid_base_executor": project
        / "experiments/implementations/spruceid/tests/run-signed-scheduled-pilot.py",
        "spruceid_verifier": project
        / "experiments/implementations/spruceid/src/bin/verify_presentation.rs",
        "spruceid_verify_wrapper": project
        / "experiments/implementations/spruceid/verify-presentation.sh",
        "spruceid_common_runner": project
        / "experiments/implementations/spruceid/run-common-presentation.sh",
        "spruceid_scheduler": Path(__file__).with_name("run_scheduled_retriever.py"),
        "procivis_robustness_shell": project
        / "experiments/implementations/procivis/tests/run-signed-scheduled-presentation-robustness.sh",
        "procivis_robustness_wrapper": project
        / "experiments/implementations/procivis/tests/analyze-signed-scheduled-presentation-robustness.py",
        "procivis_base_analyzer": project
        / "experiments/implementations/procivis/tests/analyze-signed-scheduled-pilot.py",
        "procivis_presentation_control": project
        / "experiments/implementations/procivis/source-overlay/apps/core-server/tests/procivis_presentation_control.rs",
        "procivis_integration_patch": project
        / "experiments/implementations/procivis/source-overlay/integration-tests.patch",
        "procivis_scheduled_patch": project
        / "experiments/implementations/procivis/source-overlay/scheduled-cache-interval.patch",
        "procivis_scheduler": Path(__file__).with_name(
            "run_scheduled_retriever_application_jwt.py"
        ),
        "cover_generator": Path(__file__).with_name("run_scheduled_cover.py"),
        "transparent_proxy": Path(__file__).with_name("tcp_impairment_proxy.py"),
        "lifecycle_controller": Path(__file__).with_name("run_lifecycle_controller.py"),
        "controlled_origin": Path(__file__).with_name("status_origin.py"),
        "cross_stack_capture_finalizer": Path(__file__).with_name(
            "finalize_cross_stack_capture.py"
        ),
        "scheduled_capture_finalizer": Path(__file__).with_name(
            "finalize_scheduled_capture.py"
        ),
    }
    missing = [str(path) for path in source_paths.values() if not path.is_file()]
    if missing:
        raise SystemExit("missing prospective replication sources: " + ", ".join(missing))
    if power["source_sha256"] != sha256(source_paths["power_planner"]):
        raise SystemExit("power plan has stale planner source")
    basis = project / power["fixed_reference_basis"]["path"]
    if sha256(basis) != power["fixed_reference_basis"]["sha256"]:
        raise SystemExit("power plan has stale fixed-reference input")

    args.output.mkdir(parents=True, exist_ok=True)
    seen_seeds: set[str] = set()
    seen_run_ids: set[str] = set()
    seen_schedulers: set[str] = set()
    records = []
    for ordinal in range(1, runs_per_stack + 1):
        plans = {}
        for stack in STACKS:
            seed = secrets.token_bytes(32)
            seed_hex = seed.hex()
            run_id = str(uuid.uuid4())
            directory = args.output / f"run-{ordinal:03d}" / stack
            manifest = write_plan(
                output=directory,
                implementation=stack,
                policy="scheduled",
                master_seed=seed,
                run_id=run_id,
                holders=2,
                credentials_per_holder=2,
                verifier_identities=1,
                cycles=3,
                window_seconds=2.0,
                guard_seconds=0.5,
                reset_seconds=3.0,
                scheduled_interval_seconds=5.0,
                signing_key=args.signing_key,
                lifecycle_schedule=("valid", "revoked", "reissued"),
            )
            scheduler_hash = manifest["artifacts"]["scheduler"]["sha256"]
            if seed_hex in seen_seeds or run_id in seen_run_ids or scheduler_hash in seen_schedulers:
                raise RuntimeError("independent prospective plan material unexpectedly repeated")
            seen_seeds.add(seed_hex)
            seen_run_ids.add(run_id)
            seen_schedulers.add(scheduler_hash)
            manifest_path = directory / "manifest.json"
            plans[stack] = {
                "manifest": str(manifest_path.relative_to(args.output)),
                "manifest_sha256": sha256(manifest_path),
                "master_seed_hex": seed_hex,
                "run_id": run_id,
                "ground_truth_sha256": manifest["artifacts"]["ground_truth"]["sha256"],
                "scheduler_sha256": scheduler_hash,
                "proxy_seed": f"prospective-{stack}-presentation-{ordinal:03d}",
            }
        records.append({"ordinal": ordinal, "plans": plans})

    report = {
        "schema": "vc-unlinkability.prospective-cross-stack-presentation-plan-set/v1",
        "classification": "signed-frozen-fully-prospective-three-stack-replication-plans-not-results",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "stacks": list(STACKS),
        "runs_per_stack": runs_per_stack,
        "new_signed_manifests": runs_per_stack * len(STACKS),
        "total_independent_schedule_seeds": runs_per_stack * len(STACKS),
        "schedule_pairing_across_stacks": False,
        "prior_runs_included": False,
        "windows_per_run": {
            "presentation_status": 12,
            "presentation_no_status": 12,
            "null": 12,
        },
        "total_windows": runs_per_stack * len(STACKS) * 36,
        "scheduled_interval_seconds": 5.0,
        "window_seconds": 2.0,
        "transport_intervention": {
            "transparent_tcp_proxy": True,
            "tls_terminated_by_proxy": False,
            "latency_ms_per_read": 25.0,
            "jitter_ms_per_read": 20.0,
            "rate_bytes_per_second": 200000.0,
            "packet_loss_injected": False,
            "same_origin_health_cover": True,
            "cover_offset_seconds": 2.5,
        },
        "predeclared_analysis": {
            "primary_endpoint": "per-stack mean run-level status-presentation inference recall",
            "primary_interval": "two-sided run-clustered 95% Student-t confidence interval",
            "replication_bound": 0.30,
            "freshness_bound_seconds": 6.0,
            "primary_decision_rule": (
                "replication succeeds only if the upper 95% interval endpoint is below 0.30 "
                "separately on EDC, SpruceID, and Procivis"
            ),
            "family_rule": "intersection across all three stacks; no pooling or substitution",
            "fetch_localisation_sentinels": {
                "minimum_pooled_recall_per_stack": 0.95,
                "minimum_pooled_precision_per_stack": 0.90,
            },
            "freshness_sentinels": {
                "maximum_refresh_delay_seconds": 6.0,
                "require_all_post_refresh_revoked_presentations_rejected": True,
            },
            "status_minus_control_endpoint": (
                "per-stack mean run-level difference over two-second windows; descriptive only, "
                "with no equivalence or leakage threshold"
            ),
            "tls_localisation_rule": {
                "server_to_client_byte_threshold": 975.5,
                "maximum_interpacket_cluster_gap_ms": 200.0,
                "evaluation_match_tolerance_ms": 350.0,
                "trial_windows_available_to_localiser": False,
            },
            "admission": (
                "all 36 fresh signed runs plus complete scheduler, cover, lifecycle, origin, "
                "proxy, native-decision, packet, and capture evidence"
            ),
        },
        "power_plan": {
            "path": relative(project, args.power_plan),
            "sha256": sha256(args.power_plan),
        },
        "runs": records,
        "source_paths": {name: relative(project, path) for name, path in source_paths.items()},
        "source_sha256": {name: sha256(path) for name, path in source_paths.items()},
        "index_public_key_sha256": hashlib.sha256(public).hexdigest(),
        "claim_boundary": (
            "All 36 independent schedules are signed before collection, so this may support a "
            "fully prospective controlled-localhost three-stack replication at the frozen recall "
            "bound. It is not an equivalence test, native-product result, packet-loss experiment, "
            "Internet/mobile estimate, global-observer guarantee, or general unlinkability claim."
        ),
    }
    encoded = json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"
    (args.output / "index-public-key.pem").write_bytes(public)
    (args.output / "index.json").write_bytes(encoded)
    (args.output / "index.ed25519").write_bytes(key.sign(encoded))
    (args.output / "index.json.sha256").write_text(
        hashlib.sha256(encoded).hexdigest() + "  index.json\n"
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
