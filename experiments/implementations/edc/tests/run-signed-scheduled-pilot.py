#!/usr/bin/env python3
"""Execute a signed EDC scheduled-mirror pilot observation block."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import uuid


KEY_ID = "did:example:vc-unlinkability-edc-status#key-1"
ISSUER = "did:example:vc-unlinkability-edc-status"
AUDIENCE = "did:example:vc-unlinkability-edc-verifier"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def epoch(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def sign_jwt(private_key: Path, payload: dict[str, object], typ: str, cty: str) -> str:
    header = {"alg": "RS256", "kid": KEY_ID, "typ": typ, "cty": cty}
    signing_input = (b64url(canonical(header)) + "." + b64url(canonical(payload))).encode()
    result = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private_key)],
        input=signing_input,
        capture_output=True,
        check=True,
    )
    return signing_input.decode() + "." + b64url(result.stdout)


def verify_jwt(public_key: Path, token: str, directory: Path, label: str) -> bool:
    header, payload, signature = token.split(".")
    message = directory / f".{label}.message"
    signature_file = directory / f".{label}.signature"
    message.write_bytes(f"{header}.{payload}".encode())
    signature_file.write_bytes(b64url_decode(signature))
    try:
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key),
             "-signature", str(signature_file), str(message)],
            capture_output=True,
            check=False,
        )
        return result.returncode == 0
    finally:
        message.unlink(missing_ok=True)
        signature_file.unlink(missing_ok=True)


def fresh_presentation(
    private_key: Path,
    public_key: Path,
    mirror_url: str,
    trial_id: str,
    directory: Path,
    *,
    status_index: int | None,
) -> tuple[dict[str, str], dict[str, Any]]:
    now = datetime.now(timezone.utc)
    issued_at = int(now.timestamp())
    nonce = secrets.token_urlsafe(24)
    credential: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:" + str(uuid.uuid4()),
        "type": ["VerifiableCredential", "VcuScheduledCredential"],
        "issuer": ISSUER,
        "validFrom": (now - timedelta(minutes=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "validUntil": (now + timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "credentialSubject": {"id": ISSUER, "pilot": True},
        "jti": "urn:uuid:" + str(uuid.uuid4()),
        "iat": issued_at,
    }
    if status_index is not None:
        credential["credentialStatus"] = {
            "id": f"{mirror_url}#{status_index}",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(status_index),
            "statusListCredential": mirror_url,
            "statusSize": 1,
        }
    credential_jwt = sign_jwt(private_key, credential, "vc+jwt", "vc")
    inner = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": "VerifiablePresentation",
        "holder": ISSUER,
        "aud": AUDIENCE,
        "jti": "urn:uuid:" + str(uuid.uuid4()),
        "iat": issued_at,
        "nonce": nonce,
        "verifiableCredential": [{
            "@context": "https://www.w3.org/ns/credentials/v2",
            "type": "EnvelopedVerifiableCredential",
            "id": "data:application/vc+jwt," + credential_jwt,
        }],
    }
    inner_jwt = sign_jwt(private_key, inner, "vp+jwt", "vp")
    outer = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": "EnvelopedVerifiablePresentation",
        "aud": AUDIENCE,
        "jti": "urn:uuid:" + str(uuid.uuid4()),
        "iat": issued_at,
        "nonce": nonce,
        "id": "data:application/vp+jwt," + inner_jwt,
    }
    outer_jwt = sign_jwt(private_key, outer, "vp+jwt", "vp")
    checks = {
        "credential": verify_jwt(public_key, credential_jwt, directory, trial_id + "-vc"),
        "inner_presentation": verify_jwt(public_key, inner_jwt, directory, trial_id + "-inner"),
        "outer_presentation": verify_jwt(public_key, outer_jwt, directory, trial_id + "-outer"),
    }
    if not all(checks.values()):
        raise RuntimeError(f"presentation signature preflight failed: {checks}")
    return (
        {"presentation": outer_jwt, "audience": AUDIENCE},
        {
            "issued_at": issued_at,
            "status_index": status_index,
            "credential_has_status": status_index is not None,
            "ground_truth_identifiers_embedded": False,
            "presentation_sha256": hashlib.sha256(outer_jwt.encode()).hexdigest(),
            "signature_preflight": checks,
        },
    )


def invoke(adapter_url: str, wrapper: dict[str, str], run_id: str, trial_id: str, kind: str) -> dict[str, Any]:
    request = Request(
        adapter_url.rstrip("/") + "/verify/presentation",
        data=canonical(wrapper),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-VCU-Run-Id": run_id,
            "X-VCU-Trial-Id": trial_id,
            "X-VCU-Trial-Kind": kind,
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except HTTPError as error:
        raise RuntimeError(f"EDC presentation HTTP {error.code}: {error.read().decode(errors='replace')}") from error
    except URLError as error:
        raise RuntimeError(f"EDC presentation connection failed: {error}") from error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan-manifest", type=Path, required=True)
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--adapter-url", required=True)
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--mirror-url", required=True)
    parser.add_argument("--upstream-origin-log", type=Path, required=True)
    parser.add_argument("--mirror-origin-log", type=Path, required=True)
    parser.add_argument("--start-epoch", type=float, required=True)
    parser.add_argument("--scheduler-log", type=Path, required=True)
    parser.add_argument("--lifecycle-log", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--origin-output", type=Path, required=True)
    parser.add_argument("--mirror-output", type=Path, required=True)
    args = parser.parse_args()

    project = args.adapter_dir.parent.parent
    subprocess.run(
        ["python3", str(project / "common/check_pilot_run.py"), "--manifest", str(args.plan_manifest)],
        capture_output=True,
        text=True,
        check=True,
    )
    manifest = json.loads(args.plan_manifest.read_text())
    if manifest["implementation"] != "edc" or manifest["policy"] != "scheduled":
        raise SystemExit("plan is not a signed EDC scheduled policy")
    plan_dir = args.plan_manifest.parent
    ground_truth = read_jsonl(plan_dir / manifest["artifacts"]["ground_truth"]["path"])
    credential_ids = sorted({row["credential_id"] for row in ground_truth if row["condition"] == "presentation_status"})
    credential_ordinal = {value: index for index, value in enumerate(credential_ids)}
    base_monotonic = time.monotonic() + max(0.0, args.start_epoch - time.time())
    records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="edc-scheduled-presentations.") as temporary:
        presentation_dir = Path(temporary)
        for event in ground_truth:
            window_start = float(event["planned_window_start_seconds"])
            wait = base_monotonic + window_start - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            response: dict[str, Any] | None = None
            fixture: dict[str, Any] | None = None
            action_started = None
            action_completed = None
            action_duration_ms = None
            condition = event["condition"]
            if condition != "null":
                wait = base_monotonic + float(event["planned_action_offset_seconds"]) - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
                trial_id = str(uuid.uuid4())
                if condition == "presentation_status":
                    ordinal = credential_ordinal[event["credential_id"]]
                    status_index = (7 if event["lifecycle_phase"] == "reissued" else 3) + ordinal
                else:
                    status_index = None
                wrapper, fixture = fresh_presentation(
                    args.private_key, args.public_key, args.mirror_url, trial_id,
                    presentation_dir, status_index=status_index,
                )
                invoked = time.monotonic()
                action_started = datetime.now(timezone.utc).isoformat(timespec="microseconds")
                response = invoke(
                    args.adapter_url, wrapper, manifest["run_id"], trial_id,
                    condition.replace("_", "-"),
                )
                action_completed = datetime.now(timezone.utc).isoformat(timespec="microseconds")
                action_duration_ms = round((time.monotonic() - invoked) * 1000, 3)
                correlation = response.get("correlation", {})
                if not response.get("completed") or response.get("decision") not in {"accept", "reject"}:
                    raise RuntimeError(f"unexpected EDC response in window {event['window']}: {response}")
                if correlation.get("run_id") != manifest["run_id"] or correlation.get("trial_id") != trial_id:
                    raise RuntimeError("EDC local correlation round trip failed")
                if correlation.get("forwarded_to_status_origin") is not False:
                    raise RuntimeError("EDC correlation forwarding boundary failed")
                if condition == "presentation_no_status" and response["decision"] != "accept":
                    raise RuntimeError(f"unexpected no-status decision: {response}")
            window_end = float(event["planned_window_end_seconds"])
            wait = base_monotonic + window_end - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            expected = None
            correct = None
            if condition == "presentation_status":
                expected = "reject" if event["lifecycle_phase"] == "revoked" else "accept"
                correct = response["decision"] == expected
            records.append({
                **event,
                "schema": "vc-unlinkability.edc-signed-scheduled-window/v1",
                "window_started_at": datetime.fromtimestamp(args.start_epoch + window_start, timezone.utc).isoformat(timespec="microseconds"),
                "window_ended_at": datetime.fromtimestamp(args.start_epoch + window_end, timezone.utc).isoformat(timespec="microseconds"),
                "action_started_at": action_started,
                "action_completed_at": action_completed,
                "action_duration_ms": action_duration_ms,
                "decision": None if response is None else response["decision"],
                "native_detail": None if response is None else response.get("native_detail"),
                "fresh_presentation": fixture,
                "freshness_expected_decision": expected,
                "freshness_correct": correct,
            })

    upstream_raw = args.upstream_origin_log.read_bytes()
    mirror_raw = args.mirror_origin_log.read_bytes()
    forbidden = [manifest["run_id"], ground_truth[0]["separation_canary"]]
    forbidden += [row["window_id"] for row in ground_truth]
    if any(value.encode() in upstream_raw or value.encode() in mirror_raw for value in forbidden):
        raise RuntimeError("ground-truth value leaked into an origin view")
    args.origin_output.parent.mkdir(parents=True, exist_ok=True)
    args.origin_output.write_bytes(upstream_raw)
    args.mirror_output.write_bytes(mirror_raw)

    upstream = [row for row in read_jsonl(args.upstream_origin_log) if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"]
    mirror = [row for row in read_jsonl(args.mirror_origin_log) if row.get("resource_kind") == "status_list_credential" and row.get("method") == "GET"]
    upstream_epochs = [epoch(row["observed_at"]) for row in upstream]
    mirror_epochs = [epoch(row["observed_at"]) for row in mirror]
    for row in records:
        start = args.start_epoch + float(row["planned_window_start_seconds"])
        end = args.start_epoch + float(row["planned_window_end_seconds"])
        row["origin_gets"] = sum(start <= value <= end for value in upstream_epochs)
        row["mirror_gets"] = sum(start <= value <= end for value in mirror_epochs)

    scheduler = read_jsonl(args.scheduler_log)
    lifecycle = read_jsonl(args.lifecycle_log)
    if len(scheduler) != int(manifest["design"]["expected_scheduler_ticks"]) + 1:
        raise RuntimeError("scheduled retrieval log is incomplete")
    if any(row["presentation_schedule_received"] for row in scheduler):
        raise RuntimeError("scheduler separation failed")
    if len(lifecycle) != 3 or any(row["presentation_schedule_received"] for row in lifecycle):
        raise RuntimeError("lifecycle-controller separation failed")
    status = [row for row in records if row["condition"] == "presentation_status"]
    controls = [row for row in records if row["condition"] != "presentation_status"]
    report = {
        "schema": "vc-unlinkability.edc-signed-scheduled-pilot/v1",
        "classification": "signed-controlled-scheduled-mirror-policy-pilot-analysis",
        "implementation": "eclipse-edc",
        "upstream_revision": "311eb8621ea1a0c7b71fb18d978f73ab8fc412d6",
        "run_id": manifest["run_id"],
        "policy": "scheduled",
        "scheduled_interval_seconds": manifest["design"]["scheduled_interval_seconds"],
        "result": "completed",
        "signed_plan_manifest_sha256": sha256(args.plan_manifest),
        "plan_signature_valid": True,
        "scheduler_received_presentation_schedule": False,
        "scheduler_received_lifecycle_schedule": False,
        "lifecycle_controller_received_presentation_schedule": False,
        "issuer_origin_received_ground_truth": False,
        "mirror_received_ground_truth": False,
        "tls_observer_received_ground_truth": False,
        "issuer_path_tls": True,
        "mirror_path_tls": False,
        "passive_tls_capture": True,
        "native_edc_verifier_modified": False,
        "counts": {condition: sum(row["condition"] == condition for row in records) for condition in ("presentation_status", "presentation_no_status", "null")},
        "scheduled_fetches": len(upstream),
        "scheduled_ticks": len(scheduler) - 1,
        "bootstrap_fetches": 1,
        "mirror_status_fetches": len(mirror),
        "status_decisions_by_lifecycle": {phase: [row["decision"] for row in status if row["lifecycle_phase"] == phase] for phase in ("valid", "revoked", "reissued")},
        "freshness_correct_by_lifecycle": {phase: sum(row["freshness_correct"] is True for row in status if row["lifecycle_phase"] == phase) for phase in ("valid", "revoked", "reissued")},
        "stale_status_decisions": sum(row["freshness_correct"] is False for row in status),
        "origin_gets_in_status_windows": sum(row["origin_gets"] for row in status),
        "origin_gets_in_control_windows": sum(row["origin_gets"] for row in controls),
        "mirror_gets_in_status_windows": sum(row["mirror_gets"] for row in status),
        "mirror_gets_in_control_windows": sum(row["mirror_gets"] for row in controls),
        "origin_view_sha256": hashlib.sha256(upstream_raw).hexdigest(),
        "mirror_view_sha256": hashlib.sha256(mirror_raw).hexdigest(),
        "scheduler_log": scheduler,
        "lifecycle_controller": lifecycle,
        "source_sha256": {
            "executor": sha256(Path(__file__)),
            "pilot_shell": sha256(Path(__file__).with_name("run-signed-scheduled-pilot.sh")),
            "fixture_generator": sha256(Path(__file__).with_name("make-scheduled-fixtures.py")),
            "admission_adapter": sha256(args.adapter_dir / "runner/src/main/java/org/vcunlinkability/edc/AdmissionAdapter.java"),
            "scheduler": sha256(project / "common/run_scheduled_retriever_jwt.py"),
            "lifecycle_controller": sha256(project / "common/run_lifecycle_controller.py"),
            "controlled_origin": sha256(project / "common/status_origin.py"),
        },
        "claim_boundary": (
            "Signed controlled verifier-owned mirror intervention around the unchanged native EDC "
            "BitstringStatusListRevocationService. Only the independent scheduler contacts the issuer TLS origin; "
            "the presentation path contacts a localhost mirror. This is not native EDC product behavior, a deployed "
            "privacy proxy, protection against a global observer of the verifier-local link, or a confirmatory result."
        ),
        "windows": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
