#!/usr/bin/env python3
"""Generate signed JWT status lists for the EDC scheduled-mirror experiment."""

from __future__ import annotations

import argparse
import base64
import gzip
import json
from pathlib import Path
import subprocess


KEY_ID = "did:example:vc-unlinkability-edc-status#key-1"
ISSUER = "did:example:vc-unlinkability-edc-status"
ENTRY_COUNT = 131_072
INITIAL_INDICES = tuple(range(3, 7))


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def encoded_list(revoked_indices: tuple[int, ...]) -> str:
    bits = bytearray(ENTRY_COUNT // 8)
    for index in revoked_indices:
        bits[index // 8] |= 1 << (7 - index % 8)
    return "u" + b64url(gzip.compress(bytes(bits), mtime=0))


def sign(private_key: Path, payload: dict[str, object]) -> str:
    header = {"alg": "RS256", "kid": KEY_ID, "typ": "vc+jwt", "cty": "vc"}
    signing_input = (b64url(canonical(header)) + "." + b64url(canonical(payload))).encode()
    process = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private_key)],
        input=signing_input,
        capture_output=True,
        check=True,
    )
    return signing_input.decode() + "." + b64url(process.stdout)


def status_vc(mirror_url: str, revoked_indices: tuple[int, ...]) -> dict[str, object]:
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": mirror_url,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": ISSUER,
        "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2035-01-01T00:00:00Z",
        "credentialSubject": {
            "id": mirror_url + "#list",
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": encoded_list(revoked_indices),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mirror-url", required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    private_key = args.out / "status-private-key.pem"
    public_key = args.out / "status-public-key.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private_key)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    variants = {
        "valid": (),
        "revoked": INITIAL_INDICES,
        # Reissued credentials use indices 7--10; old indices remain revoked.
        "reissued": INITIAL_INDICES,
    }
    for name, revoked in variants.items():
        vc = status_vc(args.mirror_url, revoked)
        payload = {
            "iss": ISSUER,
            "iat": 1767225600,
            "jti": f"urn:uuid:edc-scheduled-{name}-list",
            "vc": vc,
        }
        (args.out / f"{name}.jwt").write_text(sign(private_key, payload), encoding="ascii")
    print(json.dumps({"initial_indices": INITIAL_INDICES, "reissued_indices": tuple(range(7, 11))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
