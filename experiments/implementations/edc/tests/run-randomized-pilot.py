#!/usr/bin/env python3
"""Run randomized status/no-status/null calibration trials for Eclipse EDC.

This is deliberately not a DCP client.  Presentation trials invoke the local
adapter's native in-process validation-service endpoint; null trials invoke
nothing.  Run/trial identifiers are retained only in local evidence and the
adapter request, never in signed credentials/presentations or the controlled
status URL. This is a single-stack calibration, not a privacy result.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
import uuid


KEY_ID = "did:example:vc-unlinkability-edc-status#key-1"
ISSUER = "did:example:vc-unlinkability-edc-status"
AUDIENCE = "did:example:vc-unlinkability-edc-verifier"
TARGET_INDEX = 3
CONDITIONS = ("presentation_status", "presentation_no_status", "null")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sign_jwt(private_key: Path, payload: dict[str, object], *, typ: str, cty: str) -> str:
    header = {"alg": "RS256", "kid": KEY_ID, "typ": typ, "cty": cty}
    signing_input = (b64url(canonical(header)) + "." + b64url(canonical(payload))).encode("ascii")
    process = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private_key)],
        input=signing_input,
        capture_output=True,
        check=True,
    )
    return signing_input.decode("ascii") + "." + b64url(process.stdout)


def verify_jwt(public_key: Path, token: str, directory: Path, label: str) -> bool:
    header, payload, signature = token.split(".")
    message = directory / f".{label}.message"
    signature_file = directory / f".{label}.signature"
    message.write_bytes(f"{header}.{payload}".encode("ascii"))
    signature_file.write_bytes(b64url_decode(signature))
    try:
        result = subprocess.run(
            [
                "openssl", "dgst", "-sha256", "-verify", str(public_key),
                "-signature", str(signature_file), str(message),
            ],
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
    status_url: str,
    trial_id: str,
    directory: Path,
    *,
    include_status: bool,
) -> tuple[dict[str, str], dict[str, Any]]:
    now = datetime.now(timezone.utc)
    valid_from = (now - timedelta(minutes=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    valid_until = (now + timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    issued_at = int(now.timestamp())
    nonce = secrets.token_urlsafe(24)

    credential: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:" + str(uuid.uuid4()),
        "type": ["VerifiableCredential", "VcuPilotCredential"],
        "issuer": ISSUER,
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": {"id": ISSUER, "pilot": True},
        "jti": "urn:uuid:" + str(uuid.uuid4()),
        "iat": issued_at,
    }
    if include_status:
        credential["credentialStatus"] = {
            "id": status_url + f"#{TARGET_INDEX}",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(TARGET_INDEX),
            "statusListCredential": status_url,
            "statusSize": 1,
        }
    credential_jwt = sign_jwt(private_key, credential, typ="vc+jwt", cty="vc")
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
    inner_jwt = sign_jwt(private_key, inner, typ="vp+jwt", cty="vp")
    outer = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": "EnvelopedVerifiablePresentation",
        "aud": AUDIENCE,
        "jti": "urn:uuid:" + str(uuid.uuid4()),
        "iat": issued_at,
        "nonce": nonce,
        "id": "data:application/vp+jwt," + inner_jwt,
    }
    outer_jwt = sign_jwt(private_key, outer, typ="vp+jwt", cty="vp")

    checks = {
        "credential": verify_jwt(public_key, credential_jwt, directory, trial_id + "-vc"),
        "inner_presentation": verify_jwt(public_key, inner_jwt, directory, trial_id + "-inner"),
        "outer_presentation": verify_jwt(public_key, outer_jwt, directory, trial_id + "-outer"),
    }
    if not all(checks.values()):
        raise RuntimeError(f"fresh presentation signature preflight failed: {checks}")
    wrapper = {"presentation": outer_jwt, "audience": AUDIENCE}
    metadata = {
        "issued_at": issued_at,
        "nonce": nonce,
        "credential_has_status": include_status,
        "ground_truth_identifiers_embedded": False,
        "presentation_sha256": hashlib.sha256(outer_jwt.encode()).hexdigest(),
        "signature_preflight": checks,
    }
    return wrapper, metadata


def read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def status_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        event for event in events
        if event.get("resource_kind") == "status_list_credential"
        and event.get("method") == "GET"
    ]


def shuffled_conditions(trials: int, seed: str) -> list[str]:
    if trials < len(CONDITIONS) or trials % len(CONDITIONS):
        raise ValueError("trial count must be a positive multiple of three")
    conditions = [
        condition
        for condition in CONDITIONS
        for _ in range(trials // len(CONDITIONS))
    ]
    random.Random(seed).shuffle(conditions)
    return conditions


def invoke_adapter(
    adapter_dir: Path,
    adapter_url: str | None,
    wrapper_path: Path,
    wrapper: dict[str, str],
    run_id: str,
    trial_id: str,
    trial_kind: str,
) -> dict[str, Any]:
    if adapter_url is None:
        environment = os.environ.copy()
        environment.update({
            "EDC_STAGE": "presentation",
            "VCU_RUN_ID": run_id,
            "VCU_TRIAL_ID": trial_id,
            "VCU_TRIAL_KIND": trial_kind,
        })
        result = subprocess.run(
            [str(adapter_dir / "verify.sh"), str(wrapper_path)],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"native presentation failed with {result.returncode}: "
                f"{result.stdout} {result.stderr}"
            )
        return json.loads(result.stdout)

    request = Request(
        adapter_url.rstrip("/") + "/verify/presentation",
        data=canonical(wrapper),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-VCU-Run-Id": run_id,
            "X-VCU-Trial-Id": trial_id,
            "X-VCU-Trial-Kind": trial_kind,
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except HTTPError as error:
        body = error.read().decode(errors="replace")
        raise RuntimeError(f"native presentation HTTP {error.code}: {body}") from error
    except URLError as error:
        raise RuntimeError(f"native presentation connection failed: {error}") from error


def noise_schedule(trials: int, count: int, seed: str) -> list[int]:
    if count < 0 or count > trials:
        raise ValueError("noise window count must be between zero and the trial count")
    ordinals = list(range(trials))
    random.Random(seed).shuffle(ordinals)
    return sorted(ordinals[:count])


def run_noise(
    url: str,
    ca_file: Path,
    ordinals: list[int],
    base_monotonic: float,
    interval_ms: float,
    offset_ms: float,
    observations: list[dict[str, Any]],
    errors: list[str],
) -> None:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname is None:
        errors.append("background cover URL must use HTTPS with a hostname")
        return
    context = ssl.create_default_context(cafile=str(ca_file))
    connection = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port or 443,
        context=context,
        timeout=10,
    )
    try:
        for ordinal in ordinals:
            scheduled = base_monotonic + ordinal * interval_ms / 1000 + offset_ms / 1000
            remaining = scheduled - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            started_at = utc_now()
            try:
                connection.request("GET", parsed.path or "/", headers={"Connection": "keep-alive"})
                response = connection.getresponse()
                body = response.read()
                if response.status != 200:
                    raise RuntimeError(f"background cover HTTP {response.status}")
                observations.append({
                    "ordinal": ordinal,
                    "started_at": started_at,
                    "completed_at": utc_now(),
                    "http_status": response.status,
                    "response_bytes": len(body),
                })
            except Exception as error:  # preserve failure in the analysis tier
                errors.append(f"window {ordinal}: {type(error).__name__}: {error}")
                connection.close()
                connection = http.client.HTTPSConnection(
                    parsed.hostname,
                    parsed.port or 443,
                    context=context,
                    timeout=10,
                )
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--adapter-url")
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--origin-log", type=Path, required=True)
    parser.add_argument("--status-url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--origin-output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--seed", default="edc-calibration-1")
    parser.add_argument("--interval-ms", type=float, default=500.0)
    parser.add_argument("--settle-ms", type=float, default=75.0)
    parser.add_argument("--cache-ms", type=int, required=True)
    parser.add_argument("--origin-cache-control", required=True)
    parser.add_argument("--passive-tls-capture", action="store_true")
    parser.add_argument("--noise-url")
    parser.add_argument("--noise-tls-ca", type=Path)
    parser.add_argument("--noise-windows", type=int, default=0)
    parser.add_argument("--noise-seed", default="edc-noise-calibration-1")
    parser.add_argument("--noise-offset-ms", type=float, default=40.0)
    parser.add_argument("--transport-profile", default="direct-localhost")
    parser.add_argument("--transport-latency-ms", type=float, default=0.0)
    parser.add_argument("--transport-jitter-ms", type=float, default=0.0)
    parser.add_argument("--transport-rate-bytes-per-second", type=float, default=0.0)
    parser.add_argument("--transport-seed")
    parser.add_argument("--run-id")
    args = parser.parse_args()

    try:
        conditions = shuffled_conditions(args.trials, args.seed)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if args.interval_ms <= args.settle_ms or args.settle_ms < 0:
        raise SystemExit("--interval-ms must be greater than nonnegative --settle-ms")
    if args.noise_offset_ms < 0 or args.noise_offset_ms >= args.interval_ms:
        raise SystemExit("--noise-offset-ms must fall inside each trial interval")
    if args.noise_windows and (args.noise_url is None or args.noise_tls_ca is None):
        raise SystemExit("noise windows require --noise-url and --noise-tls-ca")
    if min(args.transport_latency_ms, args.transport_jitter_ms, args.transport_rate_bytes_per_second) < 0:
        raise SystemExit("transport impairment values must be nonnegative")
    parsed_status_url = urlsplit(args.status_url)
    if parsed_status_url.query or parsed_status_url.fragment:
        raise SystemExit("controlled status URL must not contain query or fragment correlation data")

    run_id = args.run_id or str(uuid.uuid4())
    uuid.UUID(run_id)
    plan_hash = hashlib.sha256(canonical(conditions)).hexdigest()
    records: list[dict[str, Any]] = []
    base_monotonic = time.monotonic() + 0.2
    run_started_at = utc_now()
    try:
        noise_ordinals = noise_schedule(args.trials, args.noise_windows, args.noise_seed)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    noise_observations: list[dict[str, Any]] = []
    noise_errors: list[str] = []
    noise_thread: threading.Thread | None = None
    if noise_ordinals:
        noise_thread = threading.Thread(
            target=run_noise,
            args=(
                args.noise_url,
                args.noise_tls_ca,
                noise_ordinals,
                base_monotonic,
                args.interval_ms,
                args.noise_offset_ms,
                noise_observations,
                noise_errors,
            ),
            name="edc-pilot-independent-cover-traffic",
        )
        noise_thread.start()

    with tempfile.TemporaryDirectory(prefix="edc-pilot-presentations.") as temp:
        presentation_dir = Path(temp)
        for ordinal, condition in enumerate(conditions):
            scheduled = base_monotonic + ordinal * args.interval_ms / 1000
            remaining = scheduled - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            trial_id = str(uuid.uuid4())
            started_monotonic = time.monotonic()
            started_at = utc_now()
            before = read_events(args.origin_log)
            response: dict[str, Any] | None = None
            fixture_metadata: dict[str, Any] | None = None
            adapter_duration_ms: float | None = None

            if condition != "null":
                correlation_trial_kind = condition.replace("_", "-")
                wrapper, fixture_metadata = fresh_presentation(
                    args.private_key,
                    args.public_key,
                    args.status_url,
                    trial_id,
                    presentation_dir,
                    include_status=condition == "presentation_status",
                )
                wrapper_path = presentation_dir / f"{trial_id}.json"
                wrapper_path.write_text(json.dumps(wrapper, sort_keys=True) + "\n")
                invoked = time.monotonic()
                response = invoke_adapter(
                    args.adapter_dir,
                    args.adapter_url,
                    wrapper_path,
                    wrapper,
                    run_id,
                    trial_id,
                    correlation_trial_kind,
                )
                adapter_duration_ms = round((time.monotonic() - invoked) * 1000, 3)
                correlation = response.get("correlation", {})
                assert response["decision"] == "accept", response
                assert response["correlation_provided"] is True, response
                assert correlation["run_id"] == run_id, response
                assert correlation["trial_id"] == trial_id, response
                assert correlation["trial_kind"] == correlation_trial_kind, response
                assert correlation["forwarded_to_status_origin"] is False, response

            elapsed = time.monotonic() - started_monotonic
            minimum_elapsed = args.settle_ms / 1000
            if elapsed < minimum_elapsed:
                time.sleep(minimum_elapsed - elapsed)
            after = read_events(args.origin_log)
            new_events = after[len(before):]
            new_status = status_events(new_events)
            encoded_events = json.dumps(new_status, sort_keys=True)
            if run_id in encoded_events or trial_id in encoded_events:
                raise AssertionError("local correlation identifier appeared in controlled-origin evidence")
            for event in new_status:
                if event["request_target"] != parsed_status_url.path:
                    raise AssertionError(("unexpected status request target", event))

            ended_at = utc_now()
            ended_monotonic = time.monotonic()
            records.append({
                "schema": "vc-unlinkability.edc-randomized-trial/v1",
                "run_id": run_id,
                "trial_id": trial_id,
                "ordinal": ordinal,
                "condition": condition,
                "execution_scope": (
                    "native-in-process-presentation-validation"
                    if condition != "null" else "no-verifier-invocation"
                ),
                "scheduled_offset_ms": round(ordinal * args.interval_ms, 3),
                "schedule_lateness_ms": round(max(0.0, (started_monotonic - scheduled) * 1000), 3),
                "started_at": started_at,
                "ended_at": ended_at,
                "duration_ms": round((ended_monotonic - started_monotonic) * 1000, 3),
                "adapter_duration_ms": adapter_duration_ms,
                "decision": None if response is None else response["decision"],
                "verification_key_resolutions": (
                    None if response is None else response["verification_key_resolutions"]
                ),
                "fresh_presentation": fixture_metadata,
                "origin_gets": len(new_status),
                "origin_request_ids": [event["request_id"] for event in new_status],
                "origin_observed_at": [event["observed_at"] for event in new_status],
            })

    if noise_thread is not None:
        noise_thread.join(timeout=15)
        if noise_thread.is_alive():
            raise RuntimeError("background cover traffic thread did not finish")
    if noise_errors:
        raise RuntimeError(f"background cover traffic failed: {noise_errors}")

    raw_origin = args.origin_log.read_bytes()
    raw_origin_text = raw_origin.decode("utf-8")
    if run_id in raw_origin_text or any(record["trial_id"] in raw_origin_text for record in records):
        raise AssertionError("ground-truth identifier appeared in the retained origin view")
    args.origin_output.parent.mkdir(parents=True, exist_ok=True)
    args.origin_output.write_bytes(raw_origin)
    all_origin_events = status_events(read_events(args.origin_log))
    source_paths = {
        "pilot_runner": Path(__file__),
        "pilot_shell": Path(__file__).with_name("run-randomized-pilot.sh"),
        "admission_adapter": args.adapter_dir / "runner/src/main/java/org/vcunlinkability/edc/AdmissionAdapter.java",
        "controlled_origin": args.adapter_dir.parent.parent / "common/status_origin.py",
    }
    report = {
        "schema": "vc-unlinkability.edc-randomized-pilot/v1",
        "classification": "randomized-single-stack-calibration-not-privacy-evidence",
        "adapter": "eclipse-edc",
        "upstream_commit": "311eb8621ea1a0c7b71fb18d978f73ab8fc412d6",
        "run_id": run_id,
        "run_started_at": run_started_at,
        "run_completed_at": utc_now(),
        "result": "completed-calibration",
        "scope": "native-in-process-status-presentation-versus-no-status-presentation-versus-null",
        "full_dcp_exchange": False,
        "privacy_finding": False,
        "audience_condition": "held constant at matching expected audience",
        "audience_effect_test": False,
        "status_representation_boundary": "application/vc+jwt with the pinned parser's legacy vc claim",
        "schedule": {
            "seed": args.seed,
            "plan_sha256": plan_hash,
            "trials": args.trials,
            "conditions": {
                condition: args.trials // len(CONDITIONS) for condition in CONDITIONS
            },
            "interval_ms": args.interval_ms,
            "settle_ms": args.settle_ms,
        },
        "cache": {"configured_validity_ms": args.cache_ms},
        "background_cover": {
            "enabled": bool(noise_ordinals),
            "transport": "persistent-tls-same-origin-health-resource" if noise_ordinals else "none",
            "schedule_independent_of_presentation_conditions": True,
            "seed": args.noise_seed if noise_ordinals else None,
            "scheduled_windows": noise_ordinals,
            "completed_requests": len(noise_observations),
            "offset_ms": args.noise_offset_ms if noise_ordinals else None,
            "analysis_tier_observations": noise_observations,
        },
        "transport": {
            "profile": args.transport_profile,
            "transparent_to_tls": args.transport_profile == "transparent-tcp-proxy",
            "tls_terminated_by_impairment_layer": False,
            "latency_ms_per_proxy_read": args.transport_latency_ms,
            "jitter_ms_per_proxy_read": args.transport_jitter_ms,
            "rate_bytes_per_second": args.transport_rate_bytes_per_second,
            "seed": args.transport_seed,
            "packet_loss_injected": False,
        },
        "origin": {
            "status_url": args.status_url,
            "cache_control": args.origin_cache_control,
            "total_status_gets": len(all_origin_events),
            "correlation_transport": "offline local trial windows and origin request IDs",
            "run_or_trial_ids_in_status_url": False,
            "adapter_correlation_headers_forwarded": False,
            "ground_truth_identifiers_embedded_in_signed_objects": False,
            "passive_tls_capture": args.passive_tls_capture,
            "tls_transport": parsed_status_url.scheme == "https",
            "observer_view_path": str(args.origin_output),
            "observer_view_sha256": hashlib.sha256(raw_origin).hexdigest(),
        },
        "counts": {
            "status_presentation_trials": sum(r["condition"] == "presentation_status" for r in records),
            "no_status_presentation_trials": sum(r["condition"] == "presentation_no_status" for r in records),
            "null_trials": sum(r["condition"] == "null" for r in records),
            "presentation_accepts": sum(r["decision"] == "accept" for r in records),
            "status_presentation_origin_gets": sum(r["origin_gets"] for r in records if r["condition"] == "presentation_status"),
            "no_status_presentation_origin_gets": sum(r["origin_gets"] for r in records if r["condition"] == "presentation_no_status"),
            "null_origin_gets": sum(r["origin_gets"] for r in records if r["condition"] == "null"),
        },
        "claim_boundary": (
            "Randomized calibration for the native EDC validation-service endpoint only. "
            "The merged output is an analysis-tier file and the origin view is retained separately. "
            + ("A passive TLS packet capture is recorded separately but no classifier or privacy inference is claimed. " if args.passive_tls_capture else "No passive TLS capture is performed. ")
            + "It is not a complete two-party DCP run, does not test audience impact, and is not a privacy result."
        ),
        "source_sha256": {
            name: hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in source_paths.items()
        },
        "integrity": {
            "manifest_signature": "unsigned-calibration",
            "analysis_and_origin_views_separated": True,
        },
        "trials": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
