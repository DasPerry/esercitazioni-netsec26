import http.client
import logging
from pathlib import Path
import socket
import stat
import threading
import unittest

from server import ClaimHTTPServer, ClaimHandler

logging.getLogger("onion_claim").setLevel(logging.CRITICAL)

BASE_DIR = Path(__file__).resolve().parent


class TestOnionClaimServer(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ClaimHTTPServer(("127.0.0.1", 0), ClaimHandler)
        self.host, self.port = self.server.server_address[:2]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read()
        finally:
            conn.close()

    def test_root_returns_200(self) -> None:
        status, _, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

    def test_claim_post_get_and_overwrite(self) -> None:
        status, _, _ = self.request(
            "POST",
            "/claim",
            body=b"token-alpha-123",
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(status, 200)

        status, headers, body = self.request("GET", "/claim")
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("Content-Type", "").startswith("text/plain"))
        self.assertEqual(body, b"token-alpha-123")

        # Secondo POST sovrascrive preservando eventuali spazi esatti
        status2, _, _ = self.request("POST", "/claim", body=b"  token-beta-456  ")
        self.assertEqual(status2, 200)

        status2, _, body2 = self.request("GET", "/claim")
        self.assertEqual(status2, 200)
        self.assertEqual(body2, b"  token-beta-456  ")

    def test_claim_chunked_encoding(self) -> None:
        raw_req = (
            b"POST /claim HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n"
            b"\r\n"
            b"5\r\n"
            b"hello\r\n"
            b"7\r\n"
            b"-onion!\r\n"
            b"0\r\n"
            b"\r\n"
        )
        with socket.create_connection((self.host, self.port), timeout=5.0) as sock:
            sock.sendall(raw_req)
            resp = b""
            while chunk := sock.recv(4096):
                resp += chunk
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"))

        status, _, body = self.request("GET", "/claim")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"hello-onion!")

    def test_unknown_paths_and_unsupported_methods(self) -> None:
        for method, path in (("GET", "/nope"), ("POST", "/nope")):
            with self.subTest(method=method, path=path):
                status, _, _ = self.request(method, path)
                self.assertEqual(status, 404)

        for method, path in (("PUT", "/"), ("POST", "/"), ("DELETE", "/claim"), ("PUT", "/claim")):
            with self.subTest(method=method, path=path):
                status, _, _ = self.request(method, path, body=b"x")
                self.assertEqual(status, 405)

    def test_concurrency_and_tor_auth_permissions(self) -> None:
        num_clients = 16
        errors: list[BaseException] = []
        barrier = threading.Barrier(num_clients)

        def worker(cid: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for i in range(10):
                    tok = f"tok_{cid}_{i}".encode("ascii")
                    st, _, _ = self.request("POST", "/claim", body=tok)
                    if st != 200:
                        raise AssertionError(f"POST /claim status {st}")
                    gst, _, gbody = self.request("GET", "/claim")
                    if gst != 200 or not gbody.startswith(b"tok_"):
                        raise AssertionError(f"GET /claim mismatch {gst} {gbody!r}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_clients)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        self.assertEqual(errors, [])

        hs_dir = BASE_DIR / "hidden_service"
        auth_dir = hs_dir / "authorized_clients"
        auth_file = auth_dir / "netsec.auth"
        self.assertEqual(stat.S_IMODE(hs_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(auth_dir.stat().st_mode), 0o700)
        self.assertTrue(auth_file.exists())
        self.assertTrue(auth_file.read_text(encoding="utf-8").strip().startswith("descriptor:x25519:"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
