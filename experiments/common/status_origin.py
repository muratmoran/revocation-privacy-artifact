#!/usr/bin/env python3
"""Serve a controlled status-list credential and record the origin's view.

The server deliberately receives no presentation/session labels.  Its JSONL
output contains only information available to a self-hosted HTTP origin.  The
credential file is read for every request so an external lifecycle controller
can replace it atomically when a credential is revoked or reissued.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


SCHEMA_VERSION = "1"
LOGGED_HEADERS = (
    "accept",
    "accept-encoding",
    "cache-control",
    "connection",
    "if-modified-since",
    "if-none-match",
    "user-agent",
)
SENSITIVE_HEADERS = ("authorization", "cookie", "proxy-authorization")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


@dataclass(frozen=True)
class Representation:
    content_type: str
    credential: Path


@dataclass(frozen=True)
class OriginConfig:
    credential: Path
    log: Path
    status_path: str = "/status/1"
    cache_control: str = "public, max-age=0, must-revalidate"
    content_type: str = "application/vc+ld+json"
    tls_enabled: bool = False
    representations: tuple[Representation, ...] = ()

    def available_representations(self) -> tuple[Representation, ...]:
        return (
            Representation(self.content_type, self.credential),
            *self.representations,
        )


def _media_type(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def _accept_ranges(value: str) -> list[tuple[str, float, int]]:
    if not value.strip():
        return [("*/*", 1.0, 0)]
    ranges: list[tuple[str, float, int]] = []
    for position, item in enumerate(value.split(",")):
        parts = [part.strip() for part in item.split(";")]
        media_range = parts[0].lower()
        quality = 1.0
        for parameter in parts[1:]:
            name, separator, raw_value = parameter.partition("=")
            if separator and name.strip().lower() == "q":
                try:
                    quality = float(raw_value.strip())
                except ValueError:
                    quality = 0.0
        if 0.0 < quality <= 1.0 and "/" in media_range:
            ranges.append((media_range, quality, position))
    return ranges


def select_representation(
    accept: str, representations: tuple[Representation, ...]
) -> Representation | None:
    """Select a configured representation from a simple HTTP Accept field.

    Exact types outrank type wildcards, which outrank */*.  Quality values and
    client order are honoured.  This is deliberately a small deterministic
    subset sufficient for the controlled clients, not a general HTTP library.
    """

    selected: Representation | None = None
    selected_score: tuple[float, int, int, int] | None = None
    for representation_index, representation in enumerate(representations):
        candidate = _media_type(representation.content_type)
        candidate_type, _, _candidate_subtype = candidate.partition("/")
        for media_range, quality, position in _accept_ranges(accept):
            range_type, _, range_subtype = media_range.partition("/")
            if media_range == candidate:
                specificity = 2
            elif range_type == candidate_type and range_subtype == "*":
                specificity = 1
            elif media_range == "*/*":
                specificity = 0
            else:
                continue
            score = (quality, specificity, -position, -representation_index)
            if selected_score is None or score > selected_score:
                selected = representation
                selected_score = score
    return selected


class JsonlWriter:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = path.open("a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, event: dict[str, Any]) -> None:
        encoded = json.dumps(event, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._handle.write(encoded + "\n")
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            if not self._handle.closed:
                self._handle.close()


class StatusOriginServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], config: OriginConfig) -> None:
        super().__init__(address, StatusOriginHandler)
        self.config = config
        self.events = JsonlWriter(config.log)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.events.close()


class StatusOriginHandler(BaseHTTPRequestHandler):
    server: StatusOriginServer
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self._handle(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle(send_body=False)

    def _handle(self, *, send_body: bool) -> None:
        started_ns = time.perf_counter_ns()
        request_id = uuid.uuid4().hex
        parsed = urlsplit(self.path)
        status = 500
        representation_bytes = 0
        body_bytes_sent = 0
        etag = ""
        resource_kind = "unknown"
        response_content_type = "application/json"

        try:
            if parsed.path == "/healthz":
                resource_kind = "health"
                payload = b'{"ready":true}\n'
                status = 200
                representation_bytes = len(payload)
                self._send_headers(
                    status=status,
                    content_type="application/json",
                    content_length=len(payload),
                    etag=None,
                    last_modified=None,
                    cache_control="no-store",
                )
                if send_body:
                    self.wfile.write(payload)
                    body_bytes_sent = len(payload)
                return

            if parsed.path != self.server.config.status_path:
                resource_kind = "not_found"
                payload = b'{"error":"not found"}\n'
                status = 404
                representation_bytes = len(payload)
                self._send_headers(
                    status=status,
                    content_type="application/json",
                    content_length=len(payload),
                    etag=None,
                    last_modified=None,
                    cache_control="no-store",
                )
                if send_body:
                    self.wfile.write(payload)
                    body_bytes_sent = len(payload)
                return

            resource_kind = "status_list_credential"
            representation = select_representation(
                self.headers.get("Accept", ""),
                self.server.config.available_representations(),
            )
            if representation is None:
                payload = b'{"error":"no acceptable representation"}\n'
                status = 406
                representation_bytes = len(payload)
                response_content_type = "application/json"
                self._send_headers(
                    status=status,
                    content_type=response_content_type,
                    content_length=len(payload),
                    etag=None,
                    last_modified=None,
                    cache_control="no-store",
                )
                if send_body:
                    self.wfile.write(payload)
                    body_bytes_sent = len(payload)
                return

            payload = representation.credential.read_bytes()
            stat = representation.credential.stat()
            representation_bytes = len(payload)
            response_content_type = representation.content_type
            etag = '"sha256-' + hashlib.sha256(payload).hexdigest() + '"'
            last_modified = formatdate(stat.st_mtime, usegmt=True)
            if_none_match = self.headers.get("If-None-Match", "")

            if if_none_match == "*" or etag in {
                value.strip() for value in if_none_match.split(",")
            }:
                status = 304
                self._send_headers(
                    status=status,
                    content_type=response_content_type,
                    content_length=0,
                    etag=etag,
                    last_modified=last_modified,
                    cache_control=self.server.config.cache_control,
                )
                return

            status = 200
            self._send_headers(
                status=status,
                content_type=response_content_type,
                content_length=len(payload),
                etag=etag,
                last_modified=last_modified,
                cache_control=self.server.config.cache_control,
            )
            if send_body:
                self.wfile.write(payload)
                body_bytes_sent = len(payload)
        except (OSError, ValueError) as exc:
            payload = json.dumps(
                {"error": "status credential unavailable", "detail": str(exc)}
            ).encode("utf-8") + b"\n"
            status = 503
            representation_bytes = len(payload)
            response_content_type = "application/json"
            self._send_headers(
                status=status,
                content_type=response_content_type,
                content_length=len(payload),
                etag=None,
                last_modified=None,
                cache_control="no-store",
            )
            if send_body:
                self.wfile.write(payload)
                body_bytes_sent = len(payload)
        finally:
            duration_ms = (time.perf_counter_ns() - started_ns) / 1_000_000
            request_headers = {
                name: self.headers.get(name, "") for name in LOGGED_HEADERS
            }
            sensitive_present = [
                name for name in SENSITIVE_HEADERS if self.headers.get(name) is not None
            ]
            event = {
                "schema_version": SCHEMA_VERSION,
                "observed_at": utc_now(),
                "request_id": request_id,
                "observer": "status_origin",
                "resource_kind": resource_kind,
                "method": self.command,
                "request_target": self.path,
                "remote_address": self.client_address[0],
                "remote_port": self.client_address[1],
                "tls": self.server.config.tls_enabled,
                "request_headers": request_headers,
                "sensitive_headers_present": sensitive_present,
                "response_status": status,
                "response_content_type": response_content_type,
                "representation_bytes": representation_bytes,
                "body_bytes_sent": body_bytes_sent,
                "etag": etag,
                "duration_ms": round(duration_ms, 3),
            }
            self.server.events.write(event)

    def _send_headers(
        self,
        *,
        status: int,
        content_type: str,
        content_length: int,
        etag: str | None,
        last_modified: str | None,
        cache_control: str,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        if etag is not None:
            self.send_header("ETag", etag)
        if last_modified is not None:
            self.send_header("Last-Modified", last_modified)
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Serve a controlled VC Bitstring Status List credential."
    )
    parser.add_argument("--credential", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--status-path", default="/status/1")
    parser.add_argument(
        "--cache-control", default="public, max-age=0, must-revalidate"
    )
    parser.add_argument("--content-type", default="application/vc+ld+json")
    parser.add_argument(
        "--representation",
        action="append",
        default=[],
        metavar="MEDIA_TYPE=PATH",
        help=(
            "Add an alternate representation selected through Accept. "
            "The primary --credential/--content-type pair remains the default."
        ),
    )
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    parser.add_argument(
        "--ready-file",
        type=Path,
        help="Write bound host/port information after the listener is ready.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if bool(args.tls_cert) != bool(args.tls_key):
        raise SystemExit("--tls-cert and --tls-key must be supplied together")
    if not args.credential.is_file():
        raise SystemExit(f"credential file not found: {args.credential}")

    representations: list[Representation] = []
    configured_media_types = {_media_type(args.content_type)}
    for value in args.representation:
        media_type, separator, raw_path = value.partition("=")
        path = Path(raw_path)
        normalised_media_type = _media_type(media_type)
        if not separator or not normalised_media_type or "/" not in normalised_media_type:
            raise SystemExit(
                f"invalid --representation {value!r}; expected MEDIA_TYPE=PATH"
            )
        if normalised_media_type in configured_media_types:
            raise SystemExit(f"duplicate representation media type: {media_type}")
        if not path.is_file():
            raise SystemExit(f"representation file not found: {path}")
        configured_media_types.add(normalised_media_type)
        representations.append(Representation(media_type.strip(), path))

    config = OriginConfig(
        credential=args.credential,
        log=args.log,
        status_path=args.status_path,
        cache_control=args.cache_control,
        content_type=args.content_type,
        tls_enabled=bool(args.tls_cert),
        representations=tuple(representations),
    )
    server = StatusOriginServer((args.host, args.port), config)
    if args.tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.tls_cert, args.tls_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)

    host, port = server.server_address[:2]
    scheme = "https" if config.tls_enabled else "http"
    if args.ready_file:
        args.ready_file.parent.mkdir(parents=True, exist_ok=True)
        ready = {
            "pid": os.getpid(),
            "base_url": f"{scheme}://{host}:{port}",
            "status_url": f"{scheme}://{host}:{port}{config.status_path}",
            "representations": [
                representation.content_type
                for representation in config.available_representations()
            ],
        }
        args.ready_file.write_text(json.dumps(ready, sort_keys=True) + "\n")

    stop = threading.Event()

    def request_stop(_signum: int, _frame: Any) -> None:
        if not stop.is_set():
            stop.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    print(f"status origin listening on {scheme}://{host}:{port}{config.status_path}")
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        if args.ready_file:
            args.ready_file.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
