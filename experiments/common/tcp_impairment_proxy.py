#!/usr/bin/env python3
"""Transparent TCP proxy with deterministic latency, jitter, and rate limiting.

The proxy forwards opaque byte streams and never terminates TLS. It is intended
for controlled localhost transport calibration, not as a network emulator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import signal
import socket
import socketserver
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class JsonlWriter:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = path.open("a", encoding="utf-8")
        self.lock = threading.Lock()

    def write(self, value: dict[str, Any]) -> None:
        with self.lock:
            self.handle.write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
            self.handle.flush()

    def close(self) -> None:
        with self.lock:
            self.handle.close()


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], args: argparse.Namespace) -> None:
        super().__init__(address, ProxyHandler)
        self.args = args
        self.writer = JsonlWriter(args.log)
        self.connection_counter = 0
        self.counter_lock = threading.Lock()

    def next_connection(self) -> int:
        with self.counter_lock:
            self.connection_counter += 1
            return self.connection_counter

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.writer.close()


class ProxyHandler(socketserver.BaseRequestHandler):
    server: ProxyServer

    def handle(self) -> None:
        connection = self.server.next_connection()
        started_at = utc_now()
        counters = {"client_to_server": 0, "server_to_client": 0}
        try:
            upstream = socket.create_connection(
                (self.server.args.target_host, self.server.args.target_port),
                timeout=10,
            )
            upstream.settimeout(30)
            self.request.settimeout(30)
        except OSError as error:
            self.server.writer.write({
                "schema": "vc-unlinkability.transparent-tcp-proxy/v1",
                "event": "connect_error",
                "connection": connection,
                "observed_at": utc_now(),
                "error": f"{type(error).__name__}: {error}",
            })
            return

        def pump(source: socket.socket, destination: socket.socket, direction: str) -> None:
            seed_material = f"{self.server.args.seed}:{connection}:{direction}".encode()
            seed = int.from_bytes(hashlib.sha256(seed_material).digest()[:8], "big")
            rng = random.Random(seed)
            try:
                while True:
                    data = source.recv(self.server.args.read_size)
                    if not data:
                        try:
                            destination.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        return
                    delay_ms = max(
                        0.0,
                        self.server.args.latency_ms
                        + rng.uniform(-self.server.args.jitter_ms, self.server.args.jitter_ms),
                    )
                    if delay_ms:
                        time.sleep(delay_ms / 1000)
                    if self.server.args.rate_bytes_per_second:
                        time.sleep(len(data) / self.server.args.rate_bytes_per_second)
                    destination.sendall(data)
                    counters[direction] += len(data)
            except (OSError, TimeoutError):
                return

        threads = [
            threading.Thread(target=pump, args=(self.request, upstream, "client_to_server"), daemon=True),
            threading.Thread(target=pump, args=(upstream, self.request, "server_to_client"), daemon=True),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        upstream.close()
        self.server.writer.write({
            "schema": "vc-unlinkability.transparent-tcp-proxy/v1",
            "event": "connection_closed",
            "connection": connection,
            "started_at": started_at,
            "completed_at": utc_now(),
            "client_address": self.client_address[0],
            "client_to_server_bytes": counters["client_to_server"],
            "server_to_client_bytes": counters["server_to_client"],
            "tls_terminated": False,
            "latency_ms_per_read": self.server.args.latency_ms,
            "jitter_ms_per_read": self.server.args.jitter_ms,
            "rate_bytes_per_second": self.server.args.rate_bytes_per_second,
        })


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--target-port", type=int, required=True)
    parser.add_argument("--latency-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--rate-bytes-per-second", type=float, default=0.0)
    parser.add_argument("--read-size", type=int, default=4096)
    parser.add_argument("--seed", default="transparent-proxy-calibration-1")
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--ready-file", type=Path, required=True)
    args = parser.parse_args()
    if args.latency_ms < 0 or args.jitter_ms < 0 or args.rate_bytes_per_second < 0:
        parser.error("latency, jitter, and rate must be nonnegative")
    if args.read_size <= 0:
        parser.error("read size must be positive")
    return args


def main() -> int:
    args = parse_args()
    server = ProxyServer((args.listen_host, args.listen_port), args)
    args.ready_file.parent.mkdir(parents=True, exist_ok=True)
    args.ready_file.write_text(json.dumps({
        "pid": __import__("os").getpid(),
        "listen": f"{args.listen_host}:{args.listen_port}",
        "target": f"{args.target_host}:{args.target_port}",
        "tls_terminated": False,
    }, sort_keys=True) + "\n")

    def stop(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        args.ready_file.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
