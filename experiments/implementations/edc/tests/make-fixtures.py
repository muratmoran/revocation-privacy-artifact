#!/usr/bin/env python3
"""Create isolated RSA-signed fixtures for the pinned EDC component control."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import subprocess
from pathlib import Path


KEY_ID = "did:example:vc-unlinkability-edc-status#key-1"
ISSUER = "did:example:vc-unlinkability-edc-status"
VERIFIER_AUDIENCE = "did:example:vc-unlinkability-edc-verifier"
TARGET_INDEX = 3
ENTRY_COUNT = 131_072


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encoded_list(revoked: bool) -> str:
    bits = bytearray(ENTRY_COUNT // 8)
    if revoked:
        bits[TARGET_INDEX // 8] |= 1 << (7 - TARGET_INDEX % 8)
    return "u" + b64url(gzip.compress(bytes(bits), mtime=0))


def status_vc(status_url: str, revoked: bool) -> dict[str, object]:
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": status_url,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": ISSUER,
        "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2035-01-01T00:00:00Z",
        "credentialSubject": {
            "id": status_url + "#list",
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": encoded_list(revoked),
        },
    }


def sign_jwt(
    private_key: Path,
    payload: dict[str, object],
    *,
    typ: str,
    cty: str,
) -> str:
    header = {"alg": "RS256", "kid": KEY_ID, "typ": typ, "cty": cty}
    signing_input = (b64url(canonical(header)) + "." + b64url(canonical(payload))).encode("ascii")
    process = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private_key)],
        input=signing_input,
        capture_output=True,
        check=True,
    )
    return signing_input.decode("ascii") + "." + b64url(process.stdout)


def sign_legacy_vc_jwt(private_key: Path, vc: dict[str, object], token_id: str) -> str:
    # The pinned EDC BaseRevocationListService verifies the JWS and then reads
    # the legacy `vc` claim. This is intentionally not represented as a
    # VC-JOSE-COSE v2 conformance fixture.
    payload = {
        "iss": ISSUER,
        "iat": 1767225600,
        "jti": token_id,
        "vc": vc,
    }
    return sign_jwt(private_key, payload, typ="vc+jwt", cty="vc")


def presentation_tokens(private_key: Path, status_url: str) -> tuple[str, str, str]:
    credential = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:vc-unlinkability-edc-presented-credential",
        "type": ["VerifiableCredential", "VcuAdmissionCredential"],
        "issuer": ISSUER,
        "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2035-01-01T00:00:00Z",
        "credentialSubject": {"id": ISSUER, "admissionControl": True},
        "credentialStatus": {
            "id": status_url + f"#{TARGET_INDEX}",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(TARGET_INDEX),
            "statusListCredential": status_url,
            "statusSize": 1,
        },
    }
    credential_jwt = sign_jwt(private_key, credential, typ="vc+jwt", cty="vc")

    inner_presentation = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": "VerifiablePresentation",
        "holder": ISSUER,
        "aud": VERIFIER_AUDIENCE,
        "verifiableCredential": [{
            "@context": "https://www.w3.org/ns/credentials/v2",
            "type": "EnvelopedVerifiableCredential",
            "id": "data:application/vc+jwt," + credential_jwt,
        }],
    }
    inner_jwt = sign_jwt(private_key, inner_presentation, typ="vp+jwt", cty="vp")
    outer_presentation = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": "EnvelopedVerifiablePresentation",
        "aud": VERIFIER_AUDIENCE,
        "id": "data:application/vp+jwt," + inner_jwt,
    }
    outer_jwt = sign_jwt(private_key, outer_presentation, typ="vp+jwt", cty="vp")
    return credential_jwt, inner_jwt, outer_jwt


def tamper_signature(token: str) -> str:
    prefix, signature = token.rsplit(".", 1)
    replacement = "A" if signature[0] != "A" else "B"
    return prefix + "." + replacement + signature[1:]


def signature_valid(public_key: Path, token: str, directory: Path, label: str) -> bool:
    header, payload, signature = token.split(".")
    message_file = directory / f".{label}-message.bin"
    signature_file = directory / f".{label}-signature.bin"
    message_file.write_bytes(f"{header}.{payload}".encode("ascii"))
    signature_file.write_bytes(b64url_decode(signature))
    result = subprocess.run(
        [
            "openssl", "dgst", "-sha256", "-verify", str(public_key),
            "-signature", str(signature_file), str(message_file),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    message_file.unlink(missing_ok=True)
    signature_file.unlink(missing_ok=True)
    return result.returncode == 0


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--status-url", required=True)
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

    valid = sign_legacy_vc_jwt(private_key, status_vc(args.status_url, False), "urn:uuid:edc-valid-list")
    revoked = sign_legacy_vc_jwt(private_key, status_vc(args.status_url, True), "urn:uuid:edc-revoked-list")
    tampered = tamper_signature(valid)
    signature_controls = {
        "valid": signature_valid(public_key, valid, args.out, "valid"),
        "revoked": signature_valid(public_key, revoked, args.out, "revoked"),
        "tampered": signature_valid(public_key, tampered, args.out, "tampered"),
    }
    assert signature_controls == {"valid": True, "revoked": True, "tampered": False}
    for name, token in (("valid", valid), ("revoked", revoked), ("tampered", tampered)):
        (args.out / f"{name}.jwt").write_text(token, encoding="ascii")

    credential_jwt, inner_presentation_jwt, presentation_jwt = presentation_tokens(
        private_key, args.status_url
    )
    tampered_presentation_jwt = tamper_signature(presentation_jwt)
    presentation_signature_controls = {
        "credential": signature_valid(public_key, credential_jwt, args.out, "credential"),
        "inner_presentation": signature_valid(public_key, inner_presentation_jwt, args.out, "inner-presentation"),
        "outer_presentation": signature_valid(public_key, presentation_jwt, args.out, "outer-presentation"),
        "tampered_outer_presentation": signature_valid(public_key, tampered_presentation_jwt, args.out, "tampered-outer-presentation"),
    }
    assert presentation_signature_controls == {
        "credential": True,
        "inner_presentation": True,
        "outer_presentation": True,
        "tampered_outer_presentation": False,
    }
    (args.out / "credential.jwt").write_text(credential_jwt, encoding="ascii")
    (args.out / "inner-presentation.jwt").write_text(inner_presentation_jwt, encoding="ascii")
    (args.out / "presentation.jwt").write_text(presentation_jwt, encoding="ascii")
    (args.out / "presentation-tampered.jwt").write_text(tampered_presentation_jwt, encoding="ascii")
    for name, token, audience in (
        ("presentation-valid", presentation_jwt, VERIFIER_AUDIENCE),
        ("presentation-wrong-audience", presentation_jwt, "did:example:wrong-verifier"),
        ("presentation-tampered", tampered_presentation_jwt, VERIFIER_AUDIENCE),
    ):
        (args.out / f"{name}.json").write_text(
            json.dumps({"presentation": token, "audience": audience}, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    credential = {
        "credentialStatus": {
            "id": args.status_url + f"#{TARGET_INDEX}",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(TARGET_INDEX),
            "statusListCredential": args.status_url,
            "statusSize": 1,
        }
    }
    (args.out / "credential-status.json").write_text(
        json.dumps(credential, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    metadata = {
        "schema": "vc-unlinkability.edc-fixtures/v1",
        "status_url": args.status_url,
        "key_id": KEY_ID,
        "issuer": ISSUER,
        "target_index": TARGET_INDEX,
        "decoded_entries": ENTRY_COUNT,
        "media_type": "application/vc+jwt",
        "legacy_vc_claim": True,
        "vc_jose_cose_v2_conformance_fixture": False,
        "signature_oracle": "openssl-dgst-rsa-sha256",
        "signature_controls": signature_controls,
        "presentation_profile": {
            "vc_jose_cose_v2_direct_payload": True,
            "outer_type": "EnvelopedVerifiablePresentation",
            "inner_type": "VerifiablePresentation",
            "credential_type": "EnvelopedVerifiableCredential",
            "audience_in_signed_payload": VERIFIER_AUDIENCE,
        },
        "presentation_signature_controls": presentation_signature_controls,
        "tampered_diff_scope": "first base64url character of valid JWT signature only",
        "sha256": {
            name: sha256(args.out / f"{name}.jwt")
            for name in ("valid", "revoked", "tampered")
        },
    }
    (args.out / "metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(metadata, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
