from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import threading
import urllib.parse

HOST = "0.0.0.0"
PORT = 8090

log = logging.getLogger("onion_claim")


class ClaimHTTPServer(ThreadingHTTPServer):
    """Server HTTP multi-thread con stato condiviso del token di proof-of-ownership."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
    ) -> None:
        self.last_token: bytes = b""
        self.lock = threading.Lock()
        super().__init__(server_address, RequestHandlerClass)


class ClaimHandler(BaseHTTPRequestHandler):
    """Gestore delle rotte / e /claim (condivise tra .onion e VPN)."""

    server: ClaimHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        log.info("%s - %s", self.address_string(), format % args)

    def _send(
        self,
        status: int,
        body: bytes = b"",
        content_type: str | None = None,
        allow: str | None = None,
    ) -> None:
        self.send_response(status)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        if allow is not None:
            self.send_header("Allow", allow)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _read_body(self) -> bytes | None:
        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            while True:
                size_line = self.rfile.readline()
                if not size_line:
                    return None
                size_hex = size_line.split(b";", 1)[0].strip()
                try:
                    size = int(size_hex, 16)
                except ValueError:
                    return None
                if size < 0:
                    return None
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    return b"".join(chunks)
                data = self.rfile.read(size)
                if len(data) != size:
                    return None
                chunks.append(data)
                crlf = self.rfile.read(2)
                if crlf not in (b"\r\n", b"\n"):
                    return None

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length < 0:
            return None
        data = self.rfile.read(length)
        if len(data) != length:
            return None
        return data

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(200)
            return

        if path == "/claim":
            with self.server.lock:
                token = self.server.last_token
            self._send(200, body=token, content_type="text/plain; charset=utf-8")
            return

        self._send(404)

    def do_POST(self) -> None:
        body = self._read_body()
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(405, allow="GET")
            return
        if path != "/claim":
            self._send(404)
            return
        if body is None:
            self._send(400)
            return

        with self.server.lock:
            self.server.last_token = body
        log.info("Ricevuto nuovo claim token (%d byte)", len(body))
        self._send(200)

    def _unsupported_method(self) -> None:
        self._read_body()
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(405, allow="GET")
            return
        if path == "/claim":
            self._send(405, allow="GET, POST")
            return
        self._send(404)

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._unsupported_method
        raise AttributeError(name)


def serve(host: str = HOST, port: int = PORT) -> None:
    """Avvia il server HTTP condiviso su porta 8090."""
    server = ClaimHTTPServer((host, port), ClaimHandler)
    log.info("Server HTTP (Onion + VPN) in ascolto su %s:%d", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Arresto del server richiesto...")
    finally:
        server.server_close()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    serve()
