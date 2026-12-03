#!/usr/bin/env python3
"""Refresh a signed JWT status-list mirror on a presentation-independent plan."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import ssl
import time
import urllib.request


MEDIA_TYPE = "application/vc+jwt"


def atomic_write(path: Path, value: bytes) -> None:
    temporary = path.with_name(path.name + ".next")
    temporary.write_bytes(value)
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scheduler", type=Path, required=True)
    parser.add_argument("--status-url", required=True)
    parser.add_argument("--tls-ca", type=Path, required=True)
    parser.add_argument("--cache-file", type=Path, required=True)
    parser.add_argument("--start-epoch", type=float, required=True)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()

    events = [
        json.loads(line)
        for line in args.scheduler.read_text().splitlines()
        if line.strip()
    ]
    context = ssl.create_default_context(cafile=str(args.tls_ca))
    args.cache_file.parent.mkdir(parents=True, exist_ok=True)
    args.log.parent.mkdir(parents=True, exist_ok=True)

    def retrieve(output, event: dict[str, object] | None) -> None:
        started = time.time()
        request = urllib.request.Request(
            args.status_url,
            headers={"Accept": MEDIA_TYPE},
        )
        with urllib.request.urlopen(request, context=context, timeout=10) as response:
            body = response.read()
            status = response.status
            media_type = response.headers.get_content_type()
        if status != 200 or media_type != MEDIA_TYPE:
            raise RuntimeError(f"unexpected scheduled response: {status} {media_type}")
        if body.count(b".") != 2:
            raise RuntimeError("scheduled response is not a compact three-part JWT")
        atomic_write(args.cache_file, body)
        row = {
            "schema": "vc-unlinkability.scheduled-retrieval-event/v1",
            "kind": "bootstrap" if event is None else "scheduled_tick",
            "tick": None if event is None else event["tick"],
            "tick_id": None if event is None else event["tick_id"],
            "planned_offset_seconds": (
                None if event is None else event["planned_offset_seconds"]
            ),
            "started_epoch_seconds": started,
            "completed_epoch_seconds": time.time(),
            "response_bytes": len(body),
            "response_sha256": hashlib.sha256(body).hexdigest(),
            "response_media_type": media_type,
            "presentation_schedule_received": False,
            "lifecycle_schedule_received": False,
            "certificate_verification_disabled": False,
            "hostname_verification_disabled": False,
        }
        output.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        output.flush()

    with args.log.open("w") as output:
        retrieve(output, None)
        for event in events:
            target = args.start_epoch + float(event["planned_offset_seconds"])
            remaining = target - time.time()
            if remaining > 0:
                time.sleep(remaining)
            retrieve(output, event)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
