# Copyright 2026 Red Hat Inc.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.

import ipaddress
import os
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


IMAGE_BITS = b'glance-store TLS 1.3 functional test image'
EXPECTED_TLS_VERSION = 'TLSv1.3'
KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537
CERTIFICATE_LIFETIME = timedelta(days=1)
KEY_FILENAME = 'key.pem'
CERTIFICATE_FILENAME = 'cert.pem'
TLS_VERSION = ssl.TLSVersion.TLSv1_3


class TLSRequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        self._record_tls_version()
        self.send_response(200)
        self.send_header('Content-Length', str(len(IMAGE_BITS)))
        self.end_headers()
        self.wfile.write(IMAGE_BITS)

    def do_HEAD(self):
        self._record_tls_version()
        self.send_response(200)
        self.send_header('Content-Length', str(len(IMAGE_BITS)))
        self.end_headers()

    def _record_tls_version(self):
        self.server.tls_version = self.connection.version()

    def log_message(self, message_format, *args):
        pass


class TLS13GetSizeMixin(object):

    def test_get_size_over_tls_13(self):
        size = self.get_size_over_tls()

        self.assertEqual(len(IMAGE_BITS), size)
        self.assertEqual(EXPECTED_TLS_VERSION, self.server.tls_version)

    def get_size_over_tls(self):
        raise NotImplementedError


def start_tls_server(test_case, handler_class=TLSRequestHandler):
    cert_path, key_path = _write_certificate(test_case.test_dir)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = TLS_VERSION
    context.load_cert_chain(cert_path, key_path)

    server = ThreadingHTTPServer(('127.0.0.1', 0), handler_class)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    test_case.addCleanup(_stop_tls_server, server, thread)
    return server, cert_path


def _write_certificate(test_dir):
    key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT,
                                   key_size=KEY_SIZE)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')
    ])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + CERTIFICATE_LIFETIME)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName('localhost'),
                x509.IPAddress(ipaddress.ip_address('127.0.0.1'))
            ]),
            critical=False)
        .sign(key, hashes.SHA256())
    )

    key_path = os.path.join(test_dir, KEY_FILENAME)
    cert_path = os.path.join(test_dir, CERTIFICATE_FILENAME)
    with open(key_path, 'wb') as key_file:
        key_file.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()))
    with open(cert_path, 'wb') as cert_file:
        cert_file.write(certificate.public_bytes(
            serialization.Encoding.PEM))

    return cert_path, key_path


def _stop_tls_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join()
