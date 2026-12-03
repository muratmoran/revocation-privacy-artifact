#!/usr/bin/env python3
"""Generate a reproducible, view-separated pilot workload plan.

This module creates plans, not measurements.  Presentation/null labels are
written only to the ground-truth file.  Scheduled retrieval ticks are produced
from a separately domain-derived seed by a function that never receives the
presentation schedule.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import random
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


SCHEMA_VERSION = "1"
CLASSIFICATION = "prepilot-plan-not-research-result"
CONDITIONS = ("presentation_status", "presentation_no_status", "null")
IMPLEMENTATIONS = ("spruceid", "procivis", "edc")
POLICIES = ("direct", "native_cache", "scheduled")
LIFECYCLE_PHASES = ("valid", "revoked", "reissued")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_json(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def derive_seed(master_seed: bytes, domain: str) -> bytes:
    return hmac.new(master_seed, domain.encode("utf-8"), hashlib.sha256).digest()


def pseudonym(seed: bytes, label: str, prefix: str) -> str:
    digest = hmac.new(seed, label.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}-{digest[:16]}"


def _rng(seed: bytes) -> random.Random:
    return random.Random(int.from_bytes(seed, byteorder="big", signed=False))


def generate_ground_truth_events(
    *,
    run_id: str,
    assignment_seed: bytes,
    identifier_seed: bytes,
    separation_canary: str,
    holders: int,
    credentials_per_holder: int,
    verifier_identities: int,
    cycles: int,
    window_seconds: float,
    guard_seconds: float,
    reset_seconds: float,
    lifecycle_schedule: tuple[str, ...] = ("valid",),
) -> tuple[list[dict[str, Any]], float]:
    """Generate balanced blocks with randomised condition order and timing."""

    if min(holders, credentials_per_holder, verifier_identities, cycles) < 1:
        raise ValueError("population and cycle counts must be positive")
    if window_seconds <= 0 or guard_seconds < 0 or reset_seconds < 0:
        raise ValueError("window must be positive; guard/reset must be nonnegative")
    if not lifecycle_schedule or any(
        phase not in LIFECYCLE_PHASES for phase in lifecycle_schedule
    ):
        raise ValueError(
            "lifecycle schedule must contain only valid, revoked, or reissued"
        )

    rng = _rng(assignment_seed)
    holder_ids = [
        pseudonym(identifier_seed, f"holder:{index}", "h")
        for index in range(holders)
    ]
    verifier_ids = [
        pseudonym(identifier_seed, f"verifier:{index}", "v")
        for index in range(verifier_identities)
    ]
    credential_ids = {
        (holder_index, credential_index): pseudonym(
            identifier_seed,
            f"credential:{holder_index}:{credential_index}",
            "c",
        )
        for holder_index in range(holders)
        for credential_index in range(credentials_per_holder)
    }
    no_status_ids = {
        holder_index: pseudonym(
            identifier_seed, f"no-status:{holder_index}", "nsc"
        )
        for holder_index in range(holders)
    }

    events: list[dict[str, Any]] = []
    current_offset = 0.0
    global_window_index = 0
    for cycle_index in range(cycles):
        lifecycle_phase = lifecycle_schedule[cycle_index % len(lifecycle_schedule)]
        if cycle_index:
            current_offset += reset_seconds
        blocks = [
            (holder_index, credential_index)
            for holder_index in range(holders)
            for credential_index in range(credentials_per_holder)
        ]
        rng.shuffle(blocks)
        for block_index, (holder_index, credential_index) in enumerate(blocks):
            conditions = list(CONDITIONS)
            rng.shuffle(conditions)
            verifier_id = verifier_ids[rng.randrange(len(verifier_ids))]
            for condition in conditions:
                window_start = current_offset
                window_end = window_start + window_seconds
                action_offset: float | None = None
                holder_id: str | None = None
                credential_id: str | None = None
                if condition != "null":
                    action_offset = window_start + rng.uniform(
                        window_seconds * 0.25, window_seconds * 0.75
                    )
                    holder_id = holder_ids[holder_index]
                    if condition == "presentation_status":
                        credential_id = credential_ids[
                            (holder_index, credential_index)
                        ]
                    else:
                        credential_id = no_status_ids[holder_index]

                events.append(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "run_id": run_id,
                        "cycle": cycle_index,
                        "block": block_index,
                        "window": global_window_index,
                        "window_id": pseudonym(
                            identifier_seed,
                            f"window:{global_window_index}",
                            "w",
                        ),
                        "condition": condition,
                        "lifecycle_phase": lifecycle_phase,
                        "planned_window_start_seconds": round(window_start, 6),
                        "planned_window_end_seconds": round(window_end, 6),
                        "planned_action_offset_seconds": (
                            None if action_offset is None else round(action_offset, 6)
                        ),
                        "holder_id": holder_id,
                        "credential_id": credential_id,
                        "verifier_id": verifier_id,
                        "separation_canary": separation_canary,
                    }
                )
                global_window_index += 1
                current_offset = window_end + guard_seconds

    total_duration = max(0.0, current_offset - guard_seconds)
    return events, round(total_duration, 6)


def generate_scheduler_events(
    *,
    run_id: str,
    scheduler_seed: bytes,
    total_duration_seconds: float,
    interval_seconds: float,
) -> list[dict[str, Any]]:
    """Generate retrieval ticks without accepting presentation information."""

    if total_duration_seconds < 0 or interval_seconds <= 0:
        raise ValueError("duration must be nonnegative and interval must be positive")
    rng = _rng(scheduler_seed)
    phase = rng.uniform(0.0, interval_seconds)
    offset = phase
    events: list[dict[str, Any]] = []
    tick = 0
    while offset <= total_duration_seconds:
        events.append(
            {
                "schema_version": SCHEMA_VERSION,
                "run_id": run_id,
                "tick": tick,
                "tick_id": pseudonym(scheduler_seed, f"tick:{tick}", "t"),
                "planned_offset_seconds": round(offset, 6),
                "interval_seconds": interval_seconds,
                "random_phase_seconds": round(phase, 6),
            }
        )
        tick += 1
        offset = phase + tick * interval_seconds
    return events


def encode_jsonl(events: Iterable[dict[str, Any]]) -> bytes:
    return b"".join(canonical_json(event) for event in events)


def write_plan(
    *,
    output: Path,
    implementation: str,
    policy: str,
    master_seed: bytes,
    run_id: str,
    holders: int,
    credentials_per_holder: int,
    verifier_identities: int,
    cycles: int,
    window_seconds: float,
    guard_seconds: float,
    reset_seconds: float,
    scheduled_interval_seconds: float | None,
    signing_key: Path | None = None,
    lifecycle_schedule: tuple[str, ...] = ("valid",),
) -> dict[str, Any]:
    if implementation not in IMPLEMENTATIONS:
        raise ValueError(f"unsupported implementation: {implementation}")
    if policy not in POLICIES:
        raise ValueError(f"unsupported policy: {policy}")
    if policy == "scheduled" and scheduled_interval_seconds is None:
        raise ValueError("scheduled policy requires an interval")
    if policy != "scheduled" and scheduled_interval_seconds is not None:
        raise ValueError("an interval is valid only for the scheduled policy")
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f"refusing to overwrite non-empty directory: {output}")
    output.mkdir(parents=True, exist_ok=True)

    assignment_seed = derive_seed(master_seed, "presentation-assignment/v1")
    identifier_seed = derive_seed(master_seed, "ground-truth-identifiers/v1")
    scheduler_seed = derive_seed(master_seed, "retrieval-schedule/v1")
    canary_seed = derive_seed(master_seed, "view-separation-canary/v1")
    separation_canary = "GT-CANARY-" + canary_seed.hex()

    ground_truth, total_duration = generate_ground_truth_events(
        run_id=run_id,
        assignment_seed=assignment_seed,
        identifier_seed=identifier_seed,
        separation_canary=separation_canary,
        holders=holders,
        credentials_per_holder=credentials_per_holder,
        verifier_identities=verifier_identities,
        cycles=cycles,
        window_seconds=window_seconds,
        guard_seconds=guard_seconds,
        reset_seconds=reset_seconds,
        lifecycle_schedule=lifecycle_schedule,
    )
    scheduler = (
        generate_scheduler_events(
            run_id=run_id,
            scheduler_seed=scheduler_seed,
            total_duration_seconds=total_duration,
            interval_seconds=float(scheduled_interval_seconds),
        )
        if policy == "scheduled"
        else []
    )

    ground_truth_bytes = encode_jsonl(ground_truth)
    scheduler_bytes = encode_jsonl(scheduler)
    lifecycle = []
    for cycle_index in range(cycles):
        first = next(event for event in ground_truth if event["cycle"] == cycle_index)
        lifecycle.append(
            {
                "schema_version": SCHEMA_VERSION,
                "run_id": run_id,
                "cycle": cycle_index,
                "lifecycle_phase": lifecycle_schedule[
                    cycle_index % len(lifecycle_schedule)
                ],
                "planned_offset_seconds": first["planned_window_start_seconds"],
            }
        )
    lifecycle_bytes = encode_jsonl(lifecycle)
    (output / "ground-truth.jsonl").write_bytes(ground_truth_bytes)
    (output / "scheduler.jsonl").write_bytes(scheduler_bytes)
    (output / "lifecycle.jsonl").write_bytes(lifecycle_bytes)

    signing_private_key: Any | None = None
    if signing_key is not None:
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )
        except ImportError as exc:
            raise ValueError(
                "the cryptography package is required for --signing-key"
            ) from exc
        try:
            signing_private_key = serialization.load_pem_private_key(
                signing_key.read_bytes(), password=None
            )
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError(f"cannot load Ed25519 signing key {signing_key}: {exc}") from exc
        if not isinstance(signing_private_key, Ed25519PrivateKey):
            raise ValueError("--signing-key must contain an Ed25519 private key")
        public_key_bytes = signing_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        (output / "manifest-public-key.pem").write_bytes(public_key_bytes)
        integrity = {
            "manifest_signature": "ed25519-detached",
            "signature_path": "manifest.ed25519",
            "public_key_path": "manifest-public-key.pem",
            "public_key_sha256": sha256_bytes(public_key_bytes),
            "note": "Detached Ed25519 signature over the exact manifest.json bytes.",
        }
    else:
        integrity = {
            "manifest_signature": "unsigned-prepilot",
            "note": "The adjacent SHA-256 file detects accidental changes; public-key signing remains a promotion gate.",
        }

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "classification": CLASSIFICATION,
        "run_id": run_id,
        "generated_at": utc_now(),
        "implementation": implementation,
        "policy": policy,
        "master_seed_hex": master_seed.hex(),
        "seed_domains": {
            "presentation_assignment_hex": assignment_seed.hex(),
            "ground_truth_identifiers_hex": identifier_seed.hex(),
            "retrieval_schedule_hex": scheduler_seed.hex(),
            "view_separation_canary_sha256": sha256_bytes(
                separation_canary.encode("utf-8")
            ),
        },
        "design": {
            "holders": holders,
            "credentials_per_holder": credentials_per_holder,
            "verifier_identities": verifier_identities,
            "cycles": cycles,
            "conditions": list(CONDITIONS),
            "lifecycle_schedule": list(lifecycle_schedule),
            "window_seconds": window_seconds,
            "guard_seconds": guard_seconds,
            "reset_seconds": reset_seconds,
            "scheduled_interval_seconds": scheduled_interval_seconds,
            "total_duration_seconds": total_duration,
            "expected_windows": len(ground_truth),
            "expected_scheduler_ticks": len(scheduler),
        },
        "artifacts": {
            "ground_truth": {
                "path": "ground-truth.jsonl",
                "sha256": sha256_bytes(ground_truth_bytes),
            },
            "scheduler": {
                "path": "scheduler.jsonl",
                "sha256": sha256_bytes(scheduler_bytes),
            },
            "lifecycle": {
                "path": "lifecycle.jsonl",
                "sha256": sha256_bytes(lifecycle_bytes),
            },
        },
        "separation": {
            "origin_receives_ground_truth": False,
            "tls_observer_receives_ground_truth": False,
            "scheduler_receives_presentation_schedule": False,
            "lifecycle_controller_receives_presentation_schedule": False,
            "join_tier": "analysis-only",
        },
        "integrity": integrity,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    (output / "manifest.json").write_bytes(manifest_bytes)
    if signing_private_key is not None:
        (output / "manifest.ed25519").write_bytes(
            signing_private_key.sign(manifest_bytes)
        )
    (output / "manifest.json.sha256").write_text(
        sha256_bytes(manifest_bytes) + "  manifest.json\n", encoding="utf-8"
    )
    return manifest


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a balanced, view-separated VC retrieval pilot plan."
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--implementation", choices=IMPLEMENTATIONS, required=True)
    parser.add_argument("--policy", choices=POLICIES, required=True)
    parser.add_argument(
        "--seed-hex",
        help="Exactly 32 bytes in hexadecimal; generated securely when omitted.",
    )
    parser.add_argument("--run-id", help="UUID; generated when omitted.")
    parser.add_argument("--holders", type=int, default=10)
    parser.add_argument("--credentials-per-holder", type=int, default=2)
    parser.add_argument("--verifier-identities", type=int, default=2)
    parser.add_argument("--cycles", type=int, default=10)
    parser.add_argument("--window-seconds", type=float, default=5.0)
    parser.add_argument("--guard-seconds", type=float, default=1.0)
    parser.add_argument("--reset-seconds", type=float, default=2.0)
    parser.add_argument("--scheduled-interval-seconds", type=float)
    parser.add_argument(
        "--lifecycle-schedule",
        default="valid",
        help=(
            "Comma-separated cycle phases, repeated if needed; each phase is "
            "valid, revoked, or reissued."
        ),
    )
    parser.add_argument(
        "--signing-key",
        type=Path,
        help="PEM-encoded Ed25519 private key for a detached manifest signature.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        master_seed = (
            bytes.fromhex(args.seed_hex) if args.seed_hex else secrets.token_bytes(32)
        )
    except ValueError as exc:
        raise SystemExit(f"invalid --seed-hex: {exc}") from exc
    if len(master_seed) != 32:
        raise SystemExit("--seed-hex must encode exactly 32 bytes")
    try:
        run_id = str(uuid.UUID(args.run_id)) if args.run_id else str(uuid.uuid4())
    except ValueError as exc:
        raise SystemExit(f"invalid --run-id: {exc}") from exc

    try:
        lifecycle_schedule = tuple(
            phase.strip() for phase in args.lifecycle_schedule.split(",") if phase.strip()
        )
        manifest = write_plan(
            output=args.output,
            implementation=args.implementation,
            policy=args.policy,
            master_seed=master_seed,
            run_id=run_id,
            holders=args.holders,
            credentials_per_holder=args.credentials_per_holder,
            verifier_identities=args.verifier_identities,
            cycles=args.cycles,
            window_seconds=args.window_seconds,
            guard_seconds=args.guard_seconds,
            reset_seconds=args.reset_seconds,
            scheduled_interval_seconds=args.scheduled_interval_seconds,
            signing_key=args.signing_key,
            lifecycle_schedule=lifecycle_schedule,
        )
    except (FileExistsError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
