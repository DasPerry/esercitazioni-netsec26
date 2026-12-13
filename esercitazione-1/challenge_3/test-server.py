from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
import http.client
import json
import logging
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from server import (
    DEFAULT_CA,
    DEFAULT_CERT,
    DEFAULT_KEY,
    MTLSHandler,
    SessionHTTPSHandler,
    ThreadedTLSServer,
    create_mtls_context,
    create_tls_context,
    ensure_server_certificate,
)

logging.getLogger("https_mtls").setLevel(logging.CRITICAL)


class SNIHTTPSConnection(http.client.HTTPSConnection):
    """Connessione HTTPS verso 127.0.0.1 che invia SNI server.netsec.lab."""

    def __init__(
        self,
        host: str,
        port: int,
        context: ssl.SSLContext,
        sni_hostname: str = "server.netsec.lab",
    ) -> None:
        super().__init__(host, port, timeout=5.0, context=context)
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_hostname)


def create_ca_and_client_cert(
    out_dir: Path,
    ca_name: str,
    client_cn: str,
) -> tuple[Path, Path, Path]:
    """Genera una CA di test e un certificato client firmato da essa."""
    now = datetime.now(timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_name)])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    client_key = ec.generate_private_key(ec.SECP256R1())
    client_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, client_cn)])
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(client_subject)
        .issuer_name(ca_subject)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(client_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = out_dir / f"{ca_name}.crt"
    client_cert_path = out_dir / f"{client_cn}.crt"
    client_key_path = out_dir / f"{client_cn}.key"

    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    client_cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    client_key_path.write_bytes(
        client_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return ca_path, client_cert_path, client_key_path


class TestHTTPSAndMTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        ensure_server_certificate(DEFAULT_CERT, DEFAULT_KEY)

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmpdir.name)

        self.tls_ctx = create_tls_context(DEFAULT_CERT, DEFAULT_KEY)
        self.https_server = ThreadedTLSServer(("127.0.0.1", 0), SessionHTTPSHandler, self.tls_ctx)
        self.https_port = self.https_server.server_port
        self.https_thread = threading.Thread(target=self.https_server.serve_forever, daemon=True)
        self.https_thread.start()

        self.real_mtls_ctx = create_mtls_context(DEFAULT_CERT, DEFAULT_KEY, DEFAULT_CA)
        self.real_mtls_server = ThreadedTLSServer(("127.0.0.1", 0), MTLSHandler, self.real_mtls_ctx)
        self.real_mtls_port = self.real_mtls_server.server_port
        self.real_mtls_thread = threading.Thread(target=self.real_mtls_server.serve_forever, daemon=True)
        self.real_mtls_thread.start()

        self.test_ca, self.alice_cert, self.alice_key = create_ca_and_client_cert(
            self.tmp_path, "Test-Course-CA", "alice-netsec"
        )
        self.rogue_ca, self.rogue_cert, self.rogue_key = create_ca_and_client_cert(
            self.tmp_path, "Rogue-CA", "mallory"
        )

        self.test_mtls_ctx = create_mtls_context(DEFAULT_CERT, DEFAULT_KEY, self.test_ca)
        self.test_mtls_server = ThreadedTLSServer(("127.0.0.1", 0), MTLSHandler, self.test_mtls_ctx)
        self.test_mtls_port = self.test_mtls_server.server_port
        self.test_mtls_thread = threading.Thread(target=self.test_mtls_server.serve_forever, daemon=True)
        self.test_mtls_thread.start()

        self.client_ctx = ssl.create_default_context(cafile=str(DEFAULT_CERT))

    def tearDown(self) -> None:
        for srv, th in (
            (self.https_server, self.https_thread),
            (self.real_mtls_server, self.real_mtls_thread),
            (self.test_mtls_server, self.test_mtls_thread),
        ):
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)
        self.tmpdir.cleanup()

    def https_request(
        self,
        port: int,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        context: ssl.SSLContext | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = SNIHTTPSConnection("127.0.0.1", port, context or self.client_ctx)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read()
        finally:
            conn.close()

    def test_tls_certificate_san_and_root(self) -> None:
        self.assertTrue(DEFAULT_CERT.exists())
        self.assertTrue(DEFAULT_KEY.exists())
        status, _, body = self.https_request(self.https_port, "GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

    def test_login_success_and_cookie_attributes(self) -> None:
        status, headers, _ = self.https_request(
            self.https_port,
            "POST",
            "/login",
            body=b'{"user": "nicola", "password": "netsec"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        set_cookie = headers.get("Set-Cookie")
        self.assertIsNotNone(set_cookie)
        assert set_cookie is not None

        parsed = SimpleCookie()
        parsed.load(set_cookie)
        self.assertIn("session", parsed)
        self.assertTrue(bool(parsed["session"]["secure"]))
        self.assertTrue(bool(parsed["session"]["httponly"]))

    def test_login_wrong_password_and_invalid_payload(self) -> None:
        status, headers, _ = self.https_request(
            self.https_port,
            "POST",
            "/login",
            body=b'{"user": "nicola", "password": "wrong"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 401)
        self.assertIsNone(headers.get("Set-Cookie"))

        status_bad, headers_bad, _ = self.https_request(
            self.https_port,
            "POST",
            "/login",
            body=b"{bad",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status_bad, 400)
        self.assertIsNone(headers_bad.get("Set-Cookie"))

    def test_me_authenticated_and_unauthenticated(self) -> None:
        status_no_cookie, _, _ = self.https_request(self.https_port, "GET", "/me")
        self.assertEqual(status_no_cookie, 401)

        status_fake, _, _ = self.https_request(
            self.https_port, "GET", "/me", headers={"Cookie": "session=invalid_token"}
        )
        self.assertEqual(status_fake, 401)

        status_login, headers, _ = self.https_request(
            self.https_port,
            "POST",
            "/login",
            body=b'{"user": "nicola", "password": "netsec"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status_login, 200)
        cookie_pair = headers.get("Set-Cookie", "").split(";", 1)[0]

        status_me, me_headers, me_body = self.https_request(
            self.https_port, "GET", "/me", headers={"Cookie": cookie_pair}
        )
        self.assertEqual(status_me, 200)
        self.assertEqual(me_headers.get("Content-Type"), "application/json")
        self.assertEqual(json.loads(me_body), {"user": "nicola"})

    def test_mtls_rejects_missing_or_untrusted_cert_with_real_ca(self) -> None:
        # Nessun certificato client -> rifiuto handshake
        with self.assertRaises((ssl.SSLError, ConnectionResetError, OSError)):
            self.https_request(self.real_mtls_port, "GET", "/whoami", context=self.client_ctx)

        # Certificato firmato da altra CA -> rifiuto handshake
        rogue_ctx = ssl.create_default_context(cafile=str(DEFAULT_CERT))
        rogue_ctx.load_cert_chain(certfile=str(self.rogue_cert), keyfile=str(self.rogue_key))
        with self.assertRaises((ssl.SSLError, ConnectionResetError, OSError)):
            self.https_request(self.real_mtls_port, "GET", "/whoami", context=rogue_ctx)

    def test_mtls_accepts_valid_cert_and_returns_cn(self) -> None:
        alice_ctx = ssl.create_default_context(cafile=str(DEFAULT_CERT))
        alice_ctx.load_cert_chain(certfile=str(self.alice_cert), keyfile=str(self.alice_key))

        status, headers, body = self.https_request(
            self.test_mtls_port, "GET", "/whoami", context=alice_ctx
        )
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("Content-Type", "").startswith("text/plain"))
        self.assertEqual(body, b"alice-netsec")

        # Verifica rifiuto senza cert e con rogue CA anche sul server di test
        with self.assertRaises((ssl.SSLError, ConnectionResetError, OSError)):
            self.https_request(self.test_mtls_port, "GET", "/whoami", context=self.client_ctx)

        rogue_ctx = ssl.create_default_context(cafile=str(DEFAULT_CERT))
        rogue_ctx.load_cert_chain(certfile=str(self.rogue_cert), keyfile=str(self.rogue_key))
        with self.assertRaises((ssl.SSLError, ConnectionResetError, OSError)):
            self.https_request(self.test_mtls_port, "GET", "/whoami", context=rogue_ctx)

    def test_concurrency_session_logins(self) -> None:
        num_clients = 12
        errors: list[BaseException] = []
        barrier = threading.Barrier(num_clients)

        def worker(cid: int) -> None:
            try:
                user = f"utente_{cid}"
                barrier.wait(timeout=5.0)
                status, headers, _ = self.https_request(
                    self.https_port,
                    "POST",
                    "/login",
                    body=json.dumps({"user": user, "password": "netsec"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                if status != 200:
                    raise AssertionError(f"Login fallito per {user}: {status}")
                cookie_pair = headers.get("Set-Cookie", "").split(";", 1)[0]
                me_status, _, me_body = self.https_request(
                    self.https_port, "GET", "/me", headers={"Cookie": cookie_pair}
                )
                if me_status != 200 or json.loads(me_body) != {"user": user}:
                    raise AssertionError(f"/me mismatch per {user}: {me_status} {me_body!r}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_clients)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
