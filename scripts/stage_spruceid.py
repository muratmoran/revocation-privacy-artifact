#!/usr/bin/env python3
"""Stage the frozen SpruceID controls with freshly generated loopback test keys."""

import argparse
from base64 import urlsafe_b64encode
import json
from pathlib import Path
import shutil

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "experiments/implementations/spruceid"
RESEARCH = ROOT / "revocation-privacy-research"


def jwk_integer(value):
    return urlsafe_b64encode(value.to_bytes(32, "big")).rstrip(b"=").decode()


def new_fixture(path):
    key = ec.generate_private_key(ec.SECP256R1()).private_numbers()
    data = {
        "kty": "EC", "crv": "P-256", "d": jwk_integer(key.private_value),
        "x": jwk_integer(key.public_numbers.x), "y": jwk_integer(key.public_numbers.y),
    }
    with path.open("x") as output:
        json.dump(data, output)
        output.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path, help="New directory outside the repository")
    destination = parser.parse_args().scratch.resolve()
    if ROOT in (destination, *destination.parents):
        parser.error("choose a scratch directory outside the repository")
    destination.mkdir(mode=0o700)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(ADAPTER / name, destination / name)
    shutil.copytree(ADAPTER / "src", destination / "src")

    fixtures = destination / "fixtures"
    fixtures.mkdir(mode=0o700)
    for name in ("test-secret-key.jwk", "holder-secret-key.jwk"):
        new_fixture(fixtures / name)

    tests = destination / "tests"
    modules = tests / "did_confirm"
    modules.mkdir(parents=True)
    controls = RESEARCH / "controls"
    for name in ("native_controls.rs", "did_document_policies.rs"):
        shutil.copy2(controls / name, tests / name)
    harness = tests / "did_confirm_harness.rs"
    shutil.copy2(controls / "did_document_policies.rs", harness)
    with harness.open("a") as output:
        output.write('\n#[path = "did_confirm/did_wall_clock_pilot.rs"]\nmod did_wall_clock_pilot;\n')
    for name in ("did_wall_clock_pilot.rs", "did_confirmation.rs"):
        shutil.copy2(controls / name, modules / name)
    shutil.copy2(RESEARCH / "results/did-wall-clock-pilot-inputs.json", modules)
    with (modules / "did_wall_clock_pilot.rs").open("a") as output:
        output.write("\nmod did_confirmation;\n")


if __name__ == "__main__":
    main()
