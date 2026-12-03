#!/usr/bin/env python3
"""Audit a pilot plan and optional observer views before data admission."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.common.pilot_plan import (
    CLASSIFICATION,
    CONDITIONS,
    SCHEMA_VERSION,
    generate_scheduler_events,
)


FORBIDDEN_OBSERVER_KEYS = {
    "condition",
    "credential_id",
    "holder_id",
    "lifecycle_phase",
    "planned_action_offset_seconds",
    "presentation_id",
    "separation_canary",
    "verifier_id",
    "window_id",
}


class AuditError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise AuditError(f"{path}:{line_number}: expected a JSON object")
        events.append(event)
    return events


def nested_keys(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            yield str(key)
            yield from nested_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from nested_keys(child)


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise AuditError(message)


def verify_manifest_digest(manifest_path: Path) -> None:
    digest_path = manifest_path.with_name(manifest_path.name + ".sha256")
    _expect(digest_path.is_file(), f"missing manifest digest: {digest_path}")
    fields = digest_path.read_text(encoding="utf-8").strip().split()
    _expect(len(fields) >= 1, f"empty manifest digest: {digest_path}")
    _expect(
        sha256_file(manifest_path) == fields[0],
        "manifest SHA-256 does not match its sidecar",
    )


def verify_artifact_hashes(manifest: dict[str, Any], directory: Path) -> None:
    for name in ("ground_truth", "scheduler"):
        record = manifest.get("artifacts", {}).get(name, {})
        path = directory / str(record.get("path", ""))
        _expect(path.is_file(), f"missing {name} artifact: {path}")
        _expect(
            sha256_file(path) == record.get("sha256"),
            f"{name} SHA-256 does not match the manifest",
        )


def verify_manifest_signature(
    manifest: dict[str, Any], manifest_path: Path
) -> bool:
    integrity = manifest.get("integrity", {})
    signature_type = integrity.get("manifest_signature")
    if signature_type == "unsigned-prepilot":
        return False
    _expect(
        signature_type == "ed25519-detached",
        f"unsupported manifest signature type: {signature_type}",
    )
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise AuditError(
            "the cryptography package is required to verify the manifest signature"
        ) from exc

    directory = manifest_path.parent
    public_key_path = directory / str(integrity.get("public_key_path", ""))
    signature_path = directory / str(integrity.get("signature_path", ""))
    _expect(public_key_path.is_file(), f"missing manifest public key: {public_key_path}")
    _expect(signature_path.is_file(), f"missing manifest signature: {signature_path}")
    _expect(
        sha256_file(public_key_path) == integrity.get("public_key_sha256"),
        "manifest public-key SHA-256 mismatch",
    )
    try:
        public_key = serialization.load_pem_public_key(public_key_path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise AuditError(f"cannot load manifest public key: {exc}") from exc
    _expect(isinstance(public_key, Ed25519PublicKey), "manifest key is not Ed25519")
    try:
        public_key.verify(signature_path.read_bytes(), manifest_path.read_bytes())
    except (OSError, InvalidSignature) as exc:
        raise AuditError("invalid detached Ed25519 manifest signature") from exc
    return True


def audit_ground_truth(
    manifest: dict[str, Any], events: list[dict[str, Any]]
) -> tuple[str, set[str]]:
    design = manifest["design"]
    expected_windows = int(design["expected_windows"])
    _expect(len(events) == expected_windows, "unexpected ground-truth event count")
    _expect(bool(events), "ground-truth schedule is empty")

    run_id = manifest["run_id"]
    windows: set[int] = set()
    canaries: set[str] = set()
    identifiers: set[str] = set()
    per_cycle: dict[int, Counter[str]] = defaultdict(Counter)
    previous_start = -1.0
    lifecycle_schedule = tuple(design.get("lifecycle_schedule", ["valid"]))
    _expect(bool(lifecycle_schedule), "empty lifecycle schedule")
    for event in events:
        _expect(event.get("schema_version") == SCHEMA_VERSION, "ground-truth schema mismatch")
        _expect(event.get("run_id") == run_id, "ground-truth run_id mismatch")
        condition = event.get("condition")
        _expect(condition in CONDITIONS, f"unknown condition: {condition}")
        cycle = event.get("cycle")
        window = event.get("window")
        _expect(isinstance(cycle, int) and cycle >= 0, "invalid cycle index")
        _expect(isinstance(window, int) and window >= 0, "invalid window index")
        _expect(window not in windows, f"duplicate window index: {window}")
        windows.add(window)
        per_cycle[cycle][condition] += 1
        expected_lifecycle = lifecycle_schedule[cycle % len(lifecycle_schedule)]
        _expect(
            event.get("lifecycle_phase") == expected_lifecycle,
            f"cycle {cycle} lifecycle does not match the signed schedule",
        )

        start = event.get("planned_window_start_seconds")
        end = event.get("planned_window_end_seconds")
        _expect(isinstance(start, (int, float)), "invalid window start")
        _expect(isinstance(end, (int, float)) and end > start, "invalid window end")
        _expect(start >= previous_start, "ground-truth windows are out of order")
        previous_start = float(start)

        canary = event.get("separation_canary")
        _expect(isinstance(canary, str) and canary, "missing separation canary")
        canaries.add(canary)
        for key in ("holder_id", "credential_id", "verifier_id", "window_id"):
            value = event.get(key)
            if value is not None:
                _expect(isinstance(value, str) and value, f"invalid {key}")
                identifiers.add(value)

        action = event.get("planned_action_offset_seconds")
        if condition == "null":
            _expect(action is None, "null window contains a presentation time")
            _expect(event.get("holder_id") is None, "null window contains a holder")
            _expect(event.get("credential_id") is None, "null window contains a credential")
        else:
            _expect(isinstance(action, (int, float)), "presentation window lacks an action time")
            _expect(start <= action <= end, "presentation action falls outside its window")
            _expect(event.get("holder_id") is not None, "presentation window lacks a holder")
            _expect(event.get("credential_id") is not None, "presentation window lacks a credential")

    _expect(len(canaries) == 1, "ground-truth file contains multiple canaries")
    expected_per_condition = (
        int(design["holders"]) * int(design["credentials_per_holder"])
    )
    _expect(len(per_cycle) == int(design["cycles"]), "unexpected cycle count")
    for cycle, counts in per_cycle.items():
        _expect(
            counts == Counter({condition: expected_per_condition for condition in CONDITIONS}),
            f"cycle {cycle} is not condition-balanced: {dict(counts)}",
        )
    return next(iter(canaries)), identifiers


def audit_scheduler(
    manifest: dict[str, Any], events: list[dict[str, Any]]
) -> None:
    design = manifest["design"]
    expected_ticks = int(design["expected_scheduler_ticks"])
    _expect(len(events) == expected_ticks, "unexpected scheduler event count")
    if manifest["policy"] != "scheduled":
        _expect(not events, "non-scheduled policy contains scheduler ticks")
        return

    forbidden = set().union(*(set(nested_keys(event)) for event in events))
    leaked = sorted(forbidden & (FORBIDDEN_OBSERVER_KEYS - {"lifecycle_phase"}))
    _expect(not leaked, f"scheduler contains presentation fields: {leaked}")
    scheduler_seed = bytes.fromhex(
        manifest["seed_domains"]["retrieval_schedule_hex"]
    )
    regenerated = generate_scheduler_events(
        run_id=manifest["run_id"],
        scheduler_seed=scheduler_seed,
        total_duration_seconds=float(design["total_duration_seconds"]),
        interval_seconds=float(design["scheduled_interval_seconds"]),
    )
    _expect(
        events == regenerated,
        "scheduler file is not reproducible from its independent seed and duration",
    )


def audit_lifecycle(
    manifest: dict[str, Any],
    ground_truth: list[dict[str, Any]],
    lifecycle: list[dict[str, Any]],
) -> None:
    design = manifest["design"]
    schedule = tuple(design.get("lifecycle_schedule", ["valid"]))
    _expect(len(lifecycle) == int(design["cycles"]), "unexpected lifecycle event count")
    forbidden = set().union(*(set(nested_keys(event)) for event in lifecycle))
    leaked = sorted(forbidden & (FORBIDDEN_OBSERVER_KEYS - {"lifecycle_phase"}))
    _expect(not leaked, f"lifecycle controller contains presentation fields: {leaked}")
    for cycle, event in enumerate(lifecycle):
        first = next(row for row in ground_truth if row["cycle"] == cycle)
        expected = {
            "schema_version": SCHEMA_VERSION,
            "run_id": manifest["run_id"],
            "cycle": cycle,
            "lifecycle_phase": schedule[cycle % len(schedule)],
            "planned_offset_seconds": first["planned_window_start_seconds"],
        }
        _expect(event == expected, f"lifecycle event {cycle} is not reproducible")


def audit_observer_view(
    *,
    path: Path,
    canary: str,
    ground_truth_identifiers: set[str],
    require_tls: bool,
) -> int:
    raw = path.read_text(encoding="utf-8")
    _expect(canary not in raw, f"ground-truth canary leaked into {path}")
    leaked_identifiers = sorted(
        identifier for identifier in ground_truth_identifiers if identifier in raw
    )
    _expect(
        not leaked_identifiers,
        f"ground-truth identifiers leaked into {path}: {leaked_identifiers[:3]}",
    )
    events = read_jsonl(path)
    for event in events:
        leaked_keys = sorted(set(nested_keys(event)) & FORBIDDEN_OBSERVER_KEYS)
        _expect(not leaked_keys, f"forbidden observer fields in {path}: {leaked_keys}")
        if require_tls:
            _expect(event.get("tls") is True, f"non-TLS origin event in {path}")
    return len(events)


def audit_run(
    *,
    manifest_path: Path,
    origin_path: Path | None = None,
    tls_view_path: Path | None = None,
    mode: str = "preflight",
) -> dict[str, Any]:
    verify_manifest_digest(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    _expect(manifest.get("schema_version") == SCHEMA_VERSION, "manifest schema mismatch")
    _expect(manifest.get("classification") == CLASSIFICATION, "manifest classification mismatch")
    directory = manifest_path.parent
    verify_artifact_hashes(manifest, directory)
    signature_valid = verify_manifest_signature(manifest, manifest_path)
    ground_truth = read_jsonl(directory / manifest["artifacts"]["ground_truth"]["path"])
    scheduler = read_jsonl(directory / manifest["artifacts"]["scheduler"]["path"])
    lifecycle = read_jsonl(directory / manifest["artifacts"]["lifecycle"]["path"])
    canary, identifiers = audit_ground_truth(manifest, ground_truth)
    audit_scheduler(manifest, scheduler)
    audit_lifecycle(manifest, ground_truth, lifecycle)

    origin_events = None
    tls_events = None
    if origin_path is not None:
        origin_events = audit_observer_view(
            path=origin_path,
            canary=canary,
            ground_truth_identifiers=identifiers,
            require_tls=mode == "admit",
        )
    if tls_view_path is not None:
        tls_events = audit_observer_view(
            path=tls_view_path,
            canary=canary,
            ground_truth_identifiers=identifiers,
            require_tls=False,
        )

    if mode == "admit":
        _expect(origin_path is not None, "admission requires an origin view")
        _expect(tls_view_path is not None, "admission requires a TLS-only view")
        _expect(bool(origin_events), "admission requires non-empty origin evidence")
        _expect(bool(tls_events), "admission requires a non-empty TLS-only view")
        _expect(signature_valid, "admission requires a valid public-key-signed manifest")

    return {
        "schema": "vc-unlinkability-pilot-run-audit/v1",
        "classification": "preflight-not-research-result",
        "ok": True,
        "mode": mode,
        "run_id": manifest["run_id"],
        "implementation": manifest["implementation"],
        "policy": manifest["policy"],
        "ground_truth_windows": len(ground_truth),
        "scheduler_ticks": len(scheduler),
        "lifecycle_events": len(lifecycle),
        "origin_events": origin_events,
        "tls_events": tls_events,
        "manifest_signature_valid": signature_valid,
        "admission_ready": mode == "admit",
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit a generated pilot run.")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--origin", type=Path)
    parser.add_argument("--tls-view", type=Path)
    parser.add_argument("--mode", choices=("preflight", "admit"), default="preflight")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        report = audit_run(
            manifest_path=args.manifest,
            origin_path=args.origin,
            tls_view_path=args.tls_view,
            mode=args.mode,
        )
    except (AuditError, KeyError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {
                    "schema": "vc-unlinkability-pilot-run-audit/v1",
                    "classification": "preflight-not-research-result",
                    "ok": False,
                    "error": str(exc),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
