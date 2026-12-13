from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import logging
from pathlib import Path
import secrets
import ssl
import threading
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CERT = BASE_DIR / "server.crt"
DEFAULT_KEY = BASE_DIR / "server.key"
DEFAULT_CA = BASE_DIR / "ca.crt"

HOST = "0.0.0.0"
HTTPS_PORT = 8443
MTLS_PORT = 8444

log = logging.getLogger("https_mtls")


def ensure_server_certificate(cert_path: Path = DEFAULT_CERT, key_path: Path = DEFAULT_KEY) -> None:
    """Genera certificato e chiave self-signed con SAN server.netsec.lab se assenti."""
    if cert_path.exists() and key_path.exists():
        return

    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "server.netsec.lab")]
    )
    now = datetime.now(timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("server.netsec.lab"),
                    x509.DNSName("localhost"),
                    x509.IPAddress(ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    log.info("Generato certificato server self-signed in %s", cert_path)


def create_tls_context(cert_path: Path = DEFAULT_CERT, key_path: Path = DEFAULT_KEY) -> ssl.SSLContext:
    """Crea il contesto TLS per la porta 8443."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def create_mtls_context(
    cert_path: Path = DEFAULT_CERT,
    key_path: Path = DEFAULT_KEY,
    ca_path: Path = DEFAULT_CA,
) -> ssl.SSLContext:
    """Crea il contesto mTLS per la porta 8444 con verifica obbligatoria della CA."""
    ctx = create_tls_context(cert_path, key_path)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_path))
    return ctx


class ThreadedTLSServer(ThreadingHTTPServer):
    """Server HTTP multi-thread che esegue l'handshake TLS dentro ciascun thread worker."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        ssl_context: ssl.SSLContext,
    ) -> None:
        self.ssl_context = ssl_context
        self.sessions: dict[str, str] = {}
        self.sessions_lock = threading.Lock()
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address) -> None:
        tls_conn = None
        try:
            tls_conn = self.ssl_context.wrap_socket(request, server_side=True)
            self.finish_request(tls_conn, client_address)
        except (ssl.SSLError, OSError) as exc:
            log.warning("Handshake o connessione TLS rifiutata da %s: %s", client_address, exc)
        except Exception:
            self.handle_error(tls_conn or request, client_address)
        finally:
            self.shutdown_request(tls_conn or request)


class _BaseHandler(BaseHTTPRequestHandler):
    server: ThreadedTLSServer

    def log_message(self, format: str, *args: object) -> None:
        log.info("[%d] %s - %s", self.server.server_port, self.address_string(), format % args)

    def _send(
        self,
        status: int,
        body: bytes = b"",
        content_type: str | None = None,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: object,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self._send(
            status,
            body=json.dumps(payload).encode("utf-8"),
            content_type="application/json",
            extra_headers=extra_headers,
        )

    def _read_body(self) -> bytes | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length < 0:
            return None
        return self.rfile.read(length)


class SessionHTTPSHandler(_BaseHandler):
    """Gestore della porta 8443: TLS base e login basato su cookie."""

    def _extract_session_user(self) -> str | None:
        cookie_headers = self.headers.get_all("Cookie") or []
        for header in cookie_headers:
            cookie = SimpleCookie()
            try:
                cookie.load(header)
            except Exception:
                continue
            morsel = cookie.get("session")
            if morsel is None:
                continue
            with self.server.sessions_lock:
                user = self.server.sessions.get(morsel.value)
            if user is not None:
                return user
        return None

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(200)
            return

        if path == "/me":
            user = self._extract_session_user()
            if user is None:
                self._send(401)
            else:
                self._send_json(200, {"user": user})
            return

        self._send(404)

    def do_POST(self) -> None:
        body = self._read_body()
        path = urllib.parse.urlparse(self.path).path
        if path != "/login":
            self._send(404)
            return

        if body is None:
            self._send(400)
            return

        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400)
            return

        if not isinstance(data, dict):
            self._send(400)
            return

        user = data.get("user")
        password = data.get("password")
        if password != "netsec":
            self._send(401)
            return

        if not isinstance(user, str) or not user:
            self._send(400)
            return

        token = secrets.token_urlsafe(32)
        with self.server.sessions_lock:
            self.server.sessions[token] = user

        cookie_header = f"session={token}; Path=/; Secure; HttpOnly"
        self._send(200, extra_headers=[("Set-Cookie", cookie_header)])


class MTLSHandler(_BaseHandler):
    """Gestore della porta 8444: autenticazione client mTLS e /whoami."""

    @staticmethod
    def _extract_common_name(cert: dict | None) -> str | None:
        if not cert:
            return None
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    return value
        return None

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(200)
            return

        if path == "/whoami":
            cn = self._extract_common_name(self.connection.getpeercert())
            if not cn:
                self._send(401)
                return
            self._send(200, body=cn.encode("utf-8"), content_type="text/plain; charset=utf-8")
            return

        self._send(404)


def serve(
    host: str = HOST,
    https_port: int = HTTPS_PORT,
    mtls_port: int = MTLS_PORT,
    cert_path: Path = DEFAULT_CERT,
    key_path: Path = DEFAULT_KEY,
    ca_path: Path = DEFAULT_CA,
) -> None:
    """Avvia entrambi i server HTTPS (8443) e mTLS (8444)."""
    ensure_server_certificate(cert_path, key_path)
    tls_ctx = create_tls_context(cert_path, key_path)
    mtls_ctx = create_mtls_context(cert_path, key_path, ca_path)

    https_server = ThreadedTLSServer((host, https_port), SessionHTTPSHandler, tls_ctx)
    mtls_server = ThreadedTLSServer((host, mtls_port), MTLSHandler, mtls_ctx)

    log.info("Server HTTPS (sessioni) in ascolto su %s:%d", host, https_port)
    log.info("Server mTLS (client auth con %s) in ascolto su %s:%d", ca_path.name, host, mtls_port)

    t_https = threading.Thread(target=https_server.serve_forever, daemon=True)
    t_mtls = threading.Thread(target=mtls_server.serve_forever, daemon=True)
    t_https.start()
    t_mtls.start()

    try:
        while t_https.is_alive() and t_mtls.is_alive():
            t_https.join(timeout=1.0)
    except KeyboardInterrupt:
        log.info("Arresto dei server richiesto...")
    finally:
        https_server.shutdown()
        mtls_server.shutdown()
        https_server.server_close()
        mtls_server.server_close()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    serve()
