from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import re
import threading
import urllib.parse

HOST = "0.0.0.0"
PORT = 8080
NOTE_RE = re.compile(r"^/notes/([0-9]+)$")

log = logging.getLogger("mini_api")


class MiniAPIServer(ThreadingHTTPServer):
    """Server HTTP concorrente con stato delle note incapsulato e thread-safe."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], RequestHandlerClass: type[BaseHTTPRequestHandler]) -> None:
        self.notes: dict[int, str] = {}
        self.next_id = 1
        self.lock = threading.Lock()
        super().__init__(server_address, RequestHandlerClass)


class MiniAPIHandler(BaseHTTPRequestHandler):
    """Gestore delle rotte /, /echo e della risorsa REST /notes."""

    server: MiniAPIServer

    def log_message(self, format: str, *args: object) -> None:
        log.info("%s - %s", self.address_string(), format % args)

    def _send(self, status: int, payload: object | None = None, allow: str | None = None) -> None:
        self.send_response(status)
        if allow is not None:
            self.send_header("Allow", allow)
        if status == 204:
            self.end_headers()
            return

        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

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

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            self._send(200)
            return

        if parsed.path == "/echo":
            params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            msg = params.get("msg", [""])[0]
            self._send(200, {"msg": msg})
            return

        match = NOTE_RE.fullmatch(parsed.path)
        if match:
            note_id = int(match.group(1))
            with self.server.lock:
                text = self.server.notes.get(note_id)
            if text is None:
                self._send(404)
            else:
                self._send(200, {"id": note_id, "text": text})
            return

        self._send(404)

    def do_POST(self) -> None:
        # Svuotiamo sempre l'eventuale body prima di inviare la risposta
        body = self._read_body()
        path = urllib.parse.urlparse(self.path).path

        if path != "/notes":
            self._send(404)
            return

        if body is None:
            self._send(400)
            return

        if self.headers.get_content_type() != "application/json":
            self._send(415)
            return

        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400)
            return

        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self._send(400)
            return

        with self.server.lock:
            note_id = self.server.next_id
            self.server.next_id += 1
            self.server.notes[note_id] = data["text"]

        self._send(201, {"id": note_id})

    def do_DELETE(self) -> None:
        match = NOTE_RE.fullmatch(urllib.parse.urlparse(self.path).path)
        if not match:
            self._send(404)
            return

        note_id = int(match.group(1))
        with self.server.lock:
            existed = self.server.notes.pop(note_id, None) is not None

        self._send(204 if existed else 404)

    def _unsupported_method(self) -> None:
        self._read_body()
        path = urllib.parse.urlparse(self.path).path
        if path == "/notes":
            self._send(405, allow="POST")
            return
        if NOTE_RE.fullmatch(path):
            self._send(405, allow="GET, DELETE")
            return
        self._send(404)

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._unsupported_method
        raise AttributeError(name)


def serve(host: str = HOST, port: int = PORT) -> None:
    """Avvia il server HTTP Mini API in ascolto fino a KeyboardInterrupt."""
    server = MiniAPIServer((host, port), MiniAPIHandler)
    log.info("Server HTTP Mini API in ascolto su %s:%d", host, port)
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
