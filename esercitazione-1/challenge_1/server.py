import logging
import socket
import threading

HOST = "0.0.0.0"
PORT = 9001
RECV_SIZE = 4096
MAX_LINE = 1024 * 1024  # 1 MiB massimo per una singola riga

log = logging.getLogger("kv_server")


def process_line(raw_line: bytes, store: dict[str, str], lock: threading.Lock) -> bytes:
    """Elabora una singola riga di comando e restituisce la risposta terminata da '\\n'."""
    if raw_line.endswith(b"\r"):
        raw_line = raw_line[:-1]

    try:
        line = raw_line.decode("utf-8")
    except UnicodeDecodeError:
        return b"ERR\n"

    if line == "":
        return b"ERR\n"

    # Non usiamo .strip() per preservare gli spazi in ECHO e nei valori di SET
    cmd, sep, rest = line.partition(" ")

    if cmd == "PING":
        return b"PONG\n" if sep == "" else b"ERR\n"

    if cmd == "ECHO":
        if not sep or rest == "":
            return b"ERR\n"
        return (rest + "\n").encode("utf-8")

    if cmd == "SET":
        if not sep:
            return b"ERR\n"
        key, sep2, value = rest.partition(" ")
        if not key or not sep2 or value == "":
            return b"ERR\n"
        with lock:
            store[key] = value
        return b"OK\n"

    if cmd == "GET":
        if not sep or not rest or " " in rest:
            return b"ERR\n"
        with lock:
            value = store.get(rest)
        if value is None:
            return b"NOT_FOUND\n"
        return (value + "\n").encode("utf-8")

    return b"ERR\n"


def handle_client(
    conn: socket.socket,
    addr: tuple[str, int],
    store: dict[str, str],
    lock: threading.Lock,
) -> None:
    """Gestisce una singola connessione client mantenendo il buffer di framing."""
    buffer = bytearray()
    log.info("Connessione stabilita con %s", addr)

    with conn:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        try:
            while data := conn.recv(RECV_SIZE):
                buffer += data

                if b"\n" not in buffer:
                    if len(buffer) > MAX_LINE:
                        conn.sendall(b"ERR\n")
                        break
                    continue

                responses: list[bytes] = []
                while (idx := buffer.find(b"\n")) != -1:
                    if idx > MAX_LINE:
                        responses.append(b"ERR\n")
                        conn.sendall(b"".join(responses))
                        return
                    raw_line = bytes(buffer[:idx])
                    del buffer[: idx + 1]
                    responses.append(process_line(raw_line, store, lock))

                if responses:
                    conn.sendall(b"".join(responses))
        except OSError as exc:
            log.warning("Errore di rete con %s: %s", addr, exc)

    log.info("Connessione chiusa con %s", addr)


class KVServer:
    """Server TCP concorrente con key-value store condiviso."""

    def __init__(self, host: str = HOST, port: int = PORT) -> None:
        self.host = host
        self.port = port
        self.store: dict[str, str] = {}
        self.lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> tuple[str, int]:
        """Avvia il socket in ascolto e il loop accept in un thread dedicato."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(128)
        self._server_sock = sock
        bound_host, bound_port = sock.getsockname()[:2]
        self.port = bound_port

        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        log.info("Server TCP in ascolto su %s:%d", bound_host, bound_port)
        return bound_host, bound_port

    def _serve_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop_event.is_set():
            try:
                conn, addr = self._server_sock.accept()
            except OSError:
                break
            threading.Thread(
                target=handle_client,
                args=(conn, addr, self.store, self.lock),
                daemon=True,
            ).start()

    def serve_forever(self) -> None:
        """Avvia il server e resta in attesa fino a KeyboardInterrupt."""
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(1.0)
        except KeyboardInterrupt:
            log.info("Arresto del server richiesto...")
        finally:
            self.stop()

    def stop(self) -> None:
        """Chiude il socket di ascolto e ferma il loop accept."""
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    KVServer(HOST, PORT).serve_forever()
