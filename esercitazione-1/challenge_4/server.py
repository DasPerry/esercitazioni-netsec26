import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
from http import HTTPStatus
from ipaddress import ip_address
import logging
from pathlib import Path
import ssl
import urllib.parse

from aioquic.asyncio import QuicConnectionProtocol, serve as quic_serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived as H3DataReceived, HeadersReceived as H3HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, QuicEvent
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import h2.config
import h2.connection
import h2.events
import h2.settings

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CERT = BASE_DIR / "server.crt"
DEFAULT_KEY = BASE_DIR / "server.key"

HOST = "0.0.0.0"
PORT = 4433

log = logging.getLogger("http3_server")


def ensure_server_certificate(
    cert_path: Path = DEFAULT_CERT,
    key_path: Path = DEFAULT_KEY,
) -> None:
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


def build_response(
    method: str,
    raw_path: str,
    proto_label: str,
    body_sha256_hex: str,
    over_tcp: bool,
    alt_port: int,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """Logica condivisa di routing per HTTP/1.1, HTTP/2 e HTTP/3."""
    path = urllib.parse.urlparse(raw_path).path
    headers: list[tuple[str, str]] = []
    if over_tcp:
        headers.append(("alt-svc", f'h3=":{alt_port}"'))

    if path == "/":
        if method == "GET":
            headers.append(("content-length", "0"))
            return 200, headers, b""
        headers.append(("allow", "GET"))
        headers.append(("content-length", "0"))
        return 405, headers, b""

    if path == "/proto":
        if method == "GET":
            body = proto_label.encode("ascii")
            headers.append(("content-type", "text/plain; charset=utf-8"))
            headers.append(("content-length", str(len(body))))
            return 200, headers, body
        headers.append(("allow", "GET"))
        headers.append(("content-length", "0"))
        return 405, headers, b""

    if path == "/hash":
        if method == "POST":
            body = body_sha256_hex.encode("ascii")
            headers.append(("content-type", "text/plain; charset=utf-8"))
            headers.append(("content-length", str(len(body))))
            return 200, headers, body
        headers.append(("allow", "POST"))
        headers.append(("content-length", "0"))
        return 405, headers, b""

    headers.append(("content-length", "0"))
    return 404, headers, b""


class H3ServerProtocol(QuicConnectionProtocol):
    """Gestore HTTP/3 su connessione QUIC con multiplexing multi-stream."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http: H3Connection | None = None
        self._streams: dict[int, tuple[str, str, "hashlib._Hash"]] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ProtocolNegotiated):
            self._http = H3Connection(self._quic)
        elif self._http is None:
            self._http = H3Connection(self._quic)

        for http_event in self._http.handle_event(event):
            if isinstance(http_event, H3HeadersReceived):
                if not http_event.is_trailers:
                    method = ""
                    raw_path = "/"
                    for name, value in http_event.headers:
                        if name == b":method":
                            method = value.decode("ascii", errors="replace")
                        elif name == b":path":
                            raw_path = value.decode("utf-8", errors="replace")
                    self._streams[http_event.stream_id] = (method, raw_path, hashlib.sha256())

                if http_event.stream_ended:
                    self._finish_stream(http_event.stream_id)

            elif isinstance(http_event, H3DataReceived):
                state = self._streams.get(http_event.stream_id)
                if state is not None and http_event.data:
                    state[2].update(http_event.data)
                if http_event.stream_ended:
                    self._finish_stream(http_event.stream_id)

    def _finish_stream(self, stream_id: int) -> None:
        state = self._streams.pop(stream_id, None)
        if state is None or self._http is None:
            return
        method, raw_path, hasher = state
        status, headers, body = build_response(
            method=method,
            raw_path=raw_path,
            proto_label="HTTP/3",
            body_sha256_hex=hasher.hexdigest(),
            over_tcp=False,
            alt_port=0,
        )
        h3_headers = [(b":status", str(status).encode("ascii"))] + [
            (k.encode("ascii"), v.encode("ascii")) for k, v in headers
        ]
        self._http.send_headers(stream_id=stream_id, headers=h3_headers, end_stream=not body)
        if body:
            self._http.send_data(stream_id=stream_id, data=body, end_stream=True)
        self.transmit()


class DualStackHTTP3Server:
    """Server asyncio che espone HTTP/3 (UDP) e HTTPS HTTP/2+HTTP/1.1 (TCP) sulla stessa porta."""

    def __init__(
        self,
        host: str = HOST,
        port: int = PORT,
        cert_path: Path = DEFAULT_CERT,
        key_path: Path = DEFAULT_KEY,
    ) -> None:
        self.host = host
        self.port = port
        self.cert_path = cert_path
        self.key_path = key_path
        self._tcp_server: asyncio.AbstractServer | None = None
        self._quic_server = None

    async def start(self) -> int:
        """Avvia i listener TCP e UDP sulla stessa porta e restituisce la porta effettiva."""
        ensure_server_certificate(self.cert_path, self.key_path)

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        tls_ctx.set_alpn_protocols(["h2", "http/1.1"])

        self._tcp_server = await asyncio.start_server(
            self._handle_tcp_client,
            host=self.host,
            port=self.port,
            ssl=tls_ctx,
            reuse_address=True,
            backlog=128,
        )
        actual_port = self._tcp_server.sockets[0].getsockname()[1]
        self.port = actual_port

        quic_config = QuicConfiguration(
            alpn_protocols=H3_ALPN,
            is_client=False,
            max_data=16 * 1024 * 1024,
            max_stream_data=2 * 1024 * 1024,
        )
        quic_config.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))

        self._quic_server = await quic_serve(
            self.host,
            actual_port,
            configuration=quic_config,
            create_protocol=H3ServerProtocol,
        )

        log.info("Server HTTPS (TCP HTTP/1.1 + HTTP/2) in ascolto su %s:%d", self.host, actual_port)
        log.info("Server HTTP/3 (UDP/QUIC ALPN h3) in ascolto su %s:%d", self.host, actual_port)
        return actual_port

    async def close(self) -> None:
        if self._quic_server is not None:
            self._quic_server.close()
            self._quic_server = None
        if self._tcp_server is not None:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None

    async def _handle_tcp_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
        try:
            if alpn == "h2":
                await self._serve_h2(reader, writer)
            else:
                await self._serve_http11(reader, writer)
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _serve_h2(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        config = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2 * 1024 * 1024})
        conn.increment_flow_control_window(16 * 1024 * 1024)
        writer.write(conn.data_to_send())
        await writer.drain()

        streams: dict[int, tuple[str, str, "hashlib._Hash"]] = {}

        while True:
            data = await reader.read(65536)
            if not data:
                break

            events = conn.receive_data(data)
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    headers_dict = dict(ev.headers)
                    method = headers_dict.get(":method", "GET")
                    raw_path = headers_dict.get(":path", "/")
                    streams[ev.stream_id] = (method, raw_path, hashlib.sha256())

                elif isinstance(ev, h2.events.DataReceived):
                    state = streams.get(ev.stream_id)
                    if state is not None and ev.data:
                        state[2].update(ev.data)
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)

                elif isinstance(ev, h2.events.StreamEnded):
                    state = streams.pop(ev.stream_id, None)
                    if state is None:
                        continue
                    method, raw_path, hasher = state
                    status, headers, body = build_response(
                        method=method,
                        raw_path=raw_path,
                        proto_label="HTTP/2",
                        body_sha256_hex=hasher.hexdigest(),
                        over_tcp=True,
                        alt_port=self.port,
                    )
                    h2_headers = [(":status", str(status))] + headers
                    conn.send_headers(ev.stream_id, h2_headers, end_stream=not body)
                    if body:
                        conn.send_data(ev.stream_id, body, end_stream=True)

                elif isinstance(ev, h2.events.ConnectionTerminated):
                    out = conn.data_to_send()
                    if out:
                        writer.write(out)
                        await writer.drain()
                    return

            out = conn.data_to_send()
            if out:
                writer.write(out)
                await writer.drain()

    async def _serve_http11(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while True:
            raw_head = await self._read_http1_head(reader)
            if raw_head is None:
                break

            lines = raw_head.split(b"\r\n")
            request_line = lines[0].decode("latin-1")
            parts = request_line.split(" ", 2)
            if len(parts) != 3:
                break
            method, raw_path, version = parts

            req_headers: dict[str, str] = {}
            for line in lines[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    req_headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()

            if req_headers.get("expect", "").lower() == "100-continue":
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await writer.drain()

            hasher = hashlib.sha256()
            if "chunked" in req_headers.get("transfer-encoding", "").lower():
                await self._read_chunked_into(reader, hasher)
            elif "content-length" in req_headers:
                try:
                    content_length = int(req_headers["content-length"])
                except ValueError:
                    break
                if content_length < 0:
                    break
                await self._read_exact_into(reader, content_length, hasher)

            status, resp_headers, body = build_response(
                method=method,
                raw_path=raw_path,
                proto_label="HTTP/1.1",
                body_sha256_hex=hasher.hexdigest(),
                over_tcp=True,
                alt_port=self.port,
            )
            conn_hdr = req_headers.get("connection", "").lower()
            should_close = conn_hdr == "close" or (version == "HTTP/1.0" and conn_hdr != "keep-alive")
            if should_close:
                resp_headers.append(("connection", "close"))

            reason = HTTPStatus(status).phrase
            header_lines = [f"HTTP/1.1 {status} {reason}\r\n".encode("ascii")]
            for name, value in resp_headers:
                header_lines.append(f"{name}: {value}\r\n".encode("ascii"))
            header_lines.append(b"\r\n")
            if body:
                header_lines.append(body)

            writer.write(b"".join(header_lines))
            await writer.drain()

            if should_close:
                break

    @staticmethod
    async def _read_http1_head(reader: asyncio.StreamReader) -> bytes | None:
        buf = bytearray()
        while True:
            line = await reader.readline()
            if not line:
                return None if not buf else bytes(buf)
            if line in (b"\r\n", b"\n"):
                if not buf:
                    continue
                return bytes(buf).rstrip(b"\r\n")
            buf += line
            if len(buf) > 64 * 1024:
                return None

    @staticmethod
    async def _read_exact_into(
        reader: asyncio.StreamReader,
        remaining: int,
        hasher: "hashlib._Hash",
    ) -> None:
        while remaining > 0:
            chunk = await reader.read(min(remaining, 65536))
            if not chunk:
                raise EOFError("Connessione chiusa durante la lettura del body")
            hasher.update(chunk)
            remaining -= len(chunk)

    @staticmethod
    async def _read_chunked_into(
        reader: asyncio.StreamReader,
        hasher: "hashlib._Hash",
    ) -> None:
        while True:
            size_line = await reader.readline()
            if not size_line:
                raise EOFError("EOF nel body chunked")
            size_hex = size_line.split(b";", 1)[0].strip()
            size = int(size_hex, 16)
            if size == 0:
                while True:
                    trailer = await reader.readline()
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                return
            data = await reader.readexactly(size)
            hasher.update(data)
            await reader.readexactly(2)  # \r\n


async def serve_forever(host: str = HOST, port: int = PORT) -> None:
    server = DualStackHTTP3Server(host=host, port=port)
    await server.start()
    try:
        await asyncio.Event().wait()
    finally:
        await server.close()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    try:
        asyncio.run(serve_forever())
    except KeyboardInterrupt:
        log.info("Arresto del server...")
