#!/usr/bin/env python3
"""Generate persistent same-origin TLS cover from a presentation-blind plan."""

from __future__ import annotations

import argparse
import http.client
import json
from pathlib import Path
import ssl
import time
from urllib.parse import urlsplit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scheduler", type=Path, required=True)
    parser.add_argument("--cover-url", required=True)
    parser.add_argument("--tls-ca", type=Path, required=True)
    parser.add_argument("--start-epoch", type=float, required=True)
    parser.add_argument("--offset-seconds", type=float, default=2.5)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()
    events = [json.loads(line) for line in args.scheduler.read_text().splitlines() if line.strip()]
    parsed = urlsplit(args.cover_url)
    if parsed.scheme != "https" or parsed.hostname is None:
        raise SystemExit("cover URL must be HTTPS")
    context = ssl.create_default_context(cafile=str(args.tls_ca))
    connection = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=context, timeout=15)
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with args.log.open("w") as output:
        try:
            for event in events:
                target = args.start_epoch + float(event["planned_offset_seconds"]) + args.offset_seconds
                remaining = target - time.time()
                if remaining > 0:
                    time.sleep(remaining)
                started = time.time()
                connection.request("GET", parsed.path or "/", headers={"Accept": "application/json", "Connection": "keep-alive"})
                response = connection.getresponse()
                body = response.read()
                if response.status != 200:
                    raise RuntimeError(f"cover response HTTP {response.status}")
                row = {
                    "schema": "vc-unlinkability.scheduled-cover-event/v1",
                    "tick": event["tick"],
                    "tick_id": event["tick_id"],
                    "planned_offset_seconds": event["planned_offset_seconds"],
                    "cover_offset_seconds": args.offset_seconds,
                    "started_epoch_seconds": started,
                    "completed_epoch_seconds": time.time(),
                    "response_bytes": len(body),
                    "presentation_schedule_received": False,
                    "lifecycle_schedule_received": False,
                    "persistent_connection": True,
                    "certificate_verification_disabled": False,
                    "hostname_verification_disabled": False,
                }
                output.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                output.flush()
        finally:
            connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
