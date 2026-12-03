"""Run the named HTTPS conformance control on synthetic loopback origins."""

import argparse
import json
import os
import ssl
import subprocess
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


ISSUER = 'issuer.fixture.invalid'
STATUS = 'status.fixture.invalid'


def certificate(name, authority=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(authority[0].subject if authority else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=authority is None, path_length=None), critical=True))
    if authority:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    return builder.sign(authority[1] if authority else key, hashes.SHA256()), key


def origin(directory, name, authority, routes, requests):
    cert, key = certificate(name, authority)
    pem = directory / f'{name}.pem'
    secret = directory / f'{name}.key'
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.headers.get('Host') != f'{name}:{self.server.server_port}' or self.path not in routes:
                self.send_error(404)
                return
            filename, media = routes[self.path]
            payload = (directory / filename).read_bytes()
            requests.append({'origin': name, 'path': self.path, 'tls_version': self.connection.version(),
                             'response_body_bytes': len(payload)})
            self.send_response(200)
            self.send_header('Content-Type', media)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(pem, secret)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def run_control(binary):
    requests = []
    with tempfile.TemporaryDirectory(prefix='d5-named-https-') as temporary:
        directory = Path(temporary)
        authority = certificate('D5 fixture root')
        (directory / 'trusted.pem').write_bytes(authority[0].public_bytes(serialization.Encoding.PEM))
        wrong_root, _ = certificate('D5 unrelated fixture root')
        (directory / 'untrusted.pem').write_bytes(wrong_root.public_bytes(serialization.Encoding.PEM))
        media = 'application/vc+ld+json'
        issuer = origin(directory, ISSUER, authority, {
            '/issuer/did.json': ('did.json', 'application/did+ld+json'),
            '/status/1': ('shared-status.json', media),
        }, requests)
        status = origin(directory, STATUS, authority, {'/status/1': ('separate-status.json', media)}, requests)
        servers = [issuer, status]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            (directory / 'fixture.json').write_text(json.dumps({
                'issuer_port': issuer.server_port, 'status_port': status.server_port,
            }))
            completed = subprocess.run([
                str(binary.resolve()), '--exact', 'named_https_presentation::named_https_fixture_control', '--nocapture',
            ], env={**os.environ, 'D5_TLS_FIXTURE_DIRECTORY': str(directory)},
                capture_output=True, text=True, timeout=45, check=False)
            if completed.returncode:
                raise RuntimeError(completed.stdout + completed.stderr)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    [line] = [line.partition('=')[2] for line in completed.stdout.splitlines() if line.startswith('D5_TLS=')]
    result = json.loads(line)
    expected = [
        (location, path) for status_origin in (ISSUER, STATUS)
        for location, path in [(status_origin, '/status/1'), (ISSUER, '/issuer/did.json'),
                               (ISSUER, '/issuer/did.json'), (ISSUER, '/issuer/did.json')]
    ]
    if [(entry['origin'], entry['path']) for entry in requests] != expected:
        raise AssertionError(f'Unexpected origin request trace: {requests}')
    if any(entry['tls_version'] != 'TLSv1.3' for entry in requests):
        raise AssertionError('Unexpected TLS protocol')
    result['origin_requests'] = requests
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True, help='compiled Rust test binary')
    options = parser.parse_args()
    print(json.dumps(run_control(options.binary), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
