
import socket
import threading
import time
import unittest

from server import KVServer


def recv_lines(sock: socket.socket, count: int) -> list[bytes]:
    """Legge esattamente `count` righe terminate da '\\n' dal socket."""
    buf = bytearray()
    lines: list[bytes] = []
    while len(lines) < count:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError(f"Connessione chiusa prematuramente dopo {len(lines)}/{count} righe")
        buf += chunk
        while (idx := buf.find(b"\n")) != -1:
            lines.append(bytes(buf[: idx + 1]))
            del buf[: idx + 1]
            if len(lines) == count:
                break
    return lines


class TestKVServer(unittest.TestCase):
    def setUp(self) -> None:
        self.server = KVServer("127.0.0.1", 0)
        self.host, self.port = self.server.start()

    def tearDown(self) -> None:
        self.server.stop()

    def connect(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=5.0)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return sock

    def send_and_expect(self, sock: socket.socket, payload: bytes, expected: list[bytes]) -> None:
        sock.sendall(payload)
        actual = recv_lines(sock, len(expected))
        self.assertEqual(actual, expected)

    def test_ping(self) -> None:
        with self.connect() as sock:
            self.send_and_expect(sock, b"PING\n", [b"PONG\n"])
            self.send_and_expect(sock, b"PING extra\n", [b"ERR\n"])
            self.send_and_expect(sock, b"ping\n", [b"ERR\n"])

    def test_echo(self) -> None:
        with self.connect() as sock:
            self.send_and_expect(sock, b"ECHO ciao\n", [b"ciao\n"])
            self.send_and_expect(
                sock,
                b"ECHO   spazi  interni e finali  \n",
                [b"  spazi  interni e finali  \n"],
            )
            self.send_and_expect(sock, b"ECHO  \n", [b" \n"])
            self.send_and_expect(sock, b"ECHO\n", [b"ERR\n"])

    def test_unknown_empty_and_crlf(self) -> None:
        with self.connect() as sock:
            self.send_and_expect(sock, b"FOO\n", [b"ERR\n"])
            self.send_and_expect(sock, b"\n", [b"ERR\n"])
            self.send_and_expect(sock, b"PING\r\n", [b"PONG\n"])

    def test_set_and_get_lifecycle(self) -> None:
        with self.connect() as sock:
            self.send_and_expect(sock, b"GET missing\n", [b"NOT_FOUND\n"])
            self.send_and_expect(sock, b"SET k v\n", [b"OK\n"])
            self.send_and_expect(sock, b"GET k\n", [b"v\n"])
            self.send_and_expect(sock, b"SET k new value with  spaces \n", [b"OK\n"])
            self.send_and_expect(sock, b"GET k\n", [b"new value with  spaces \n"])

    def test_set_and_get_errors(self) -> None:
        bad_commands = [
            b"SET\n",
            b"SET k\n",
            b"SET k \n",
            b"SET  v\n",
            b"GET\n",
            b"GET \n",
            b"GET k1 k2\n",
        ]
        with self.connect() as sock:
            for cmd in bad_commands:
                with self.subTest(cmd=cmd):
                    self.send_and_expect(sock, cmd, [b"ERR\n"])

    def test_shared_visibility_across_connections(self) -> None:
        with self.connect() as sock_a, self.connect() as sock_b:
            self.send_and_expect(sock_a, b"SET shared_key hello_world\n", [b"OK\n"])
            self.send_and_expect(sock_b, b"GET shared_key\n", [b"hello_world\n"])
            self.send_and_expect(sock_b, b"SET shared_key updated_val\n", [b"OK\n"])
            self.send_and_expect(sock_a, b"GET shared_key\n", [b"updated_val\n"])

    def test_coalesced_commands_in_single_segment(self) -> None:
        with self.connect() as sock:
            self.send_and_expect(
                sock,
                b"PING\nSET a 1\nGET a\nECHO ok\n",
                [b"PONG\n", b"OK\n", b"1\n", b"ok\n"],
            )

    def test_fragmented_commands_one_byte_at_a_time(self) -> None:
        payload = b"SET split hello world\nGET split\n"
        with self.connect() as sock:
            for i in range(len(payload)):
                sock.sendall(payload[i : i + 1])
                time.sleep(0.001)
            responses = recv_lines(sock, 2)
            self.assertEqual(responses, [b"OK\n", b"hello world\n"])

    def test_concurrency_many_clients(self) -> None:
        num_clients = 16
        rounds = 50
        errors: list[BaseException] = []
        barrier = threading.Barrier(num_clients)

        def worker(client_id: int) -> None:
            try:
                with self.connect() as sock:
                    barrier.wait(timeout=5.0)
                    for i in range(rounds):
                        key = f"c{client_id}_k{i}"
                        val = f"val_{client_id}_{i} with spaces"
                        batch = (
                            f"PING\n"
                            f"ECHO msg_{client_id}_{i}\n"
                            f"SET {key} {val}\n"
                            f"GET {key}\n"
                        ).encode("utf-8")
                        expected = [
                            b"PONG\n",
                            f"msg_{client_id}_{i}\n".encode("utf-8"),
                            b"OK\n",
                            f"{val}\n".encode("utf-8"),
                        ]
                        sock.sendall(batch)
                        actual = recv_lines(sock, 4)
                        if actual != expected:
                            raise AssertionError(f"Client {client_id} mismatch: {actual} != {expected}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(cid,)) for cid in range(num_clients)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(errors, [])

        with self.connect() as sock:
            self.send_and_expect(sock, b"GET c0_k0\n", [b"val_0_0 with spaces\n"])
            self.send_and_expect(sock, b"GET c15_k49\n", [b"val_15_49 with spaces\n"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
