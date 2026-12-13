import http.client
import json
import logging
import threading
import unittest

from server import MiniAPIHandler, MiniAPIServer

logging.getLogger("mini_api").setLevel(logging.CRITICAL)


class TestMiniAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.server = MiniAPIServer(("127.0.0.1", 0), MiniAPIHandler)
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
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, resp.headers, data
        finally:
            conn.close()

    def test_routing_root_and_unknown(self) -> None:
        status, _, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

        for method, path in [("GET", "/unknown"), ("POST", "/unknown"), ("DELETE", "/unknown")]:
            with self.subTest(method=method, path=path):
                status, _, _ = self.request(method, path)
                self.assertEqual(status, 404)

    def test_echo_json(self) -> None:
        cases = [
            ("/echo?msg=hello%20world", "hello world"),
            ("/echo?msg=hello+world%26more%3D1", "hello world&more=1"),
            ("/echo?msg=", ""),
            ("/echo?msg=ciao%20%C3%A0%E2%82%AC", "ciao à€"),
        ]
        for path, expected_msg in cases:
            with self.subTest(path=path):
                status, headers, body = self.request("GET", path)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get("Content-Type"), "application/json")
                self.assertEqual(json.loads(body.decode("utf-8")), {"msg": expected_msg})

    def test_post_notes_and_charset(self) -> None:
        status, headers, body = self.request(
            "POST",
            "/notes",
            body=json.dumps({"text": "prima nota"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertEqual(json.loads(body), {"id": 1})

        status2, headers2, body2 = self.request(
            "POST",
            "/notes",
            body=json.dumps({"text": "seconda nota"}).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
        self.assertEqual(status2, 201)
        self.assertEqual(headers2.get("Content-Type"), "application/json")
        self.assertEqual(json.loads(body2), {"id": 2})

    def test_get_and_delete_notes_lifecycle(self) -> None:
        status, _, body = self.request(
            "POST",
            "/notes",
            body=b'{"text": "nota persistente"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 201)
        nid = json.loads(body)["id"]

        status, headers, body = self.request("GET", f"/notes/{nid}")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertEqual(json.loads(body), {"id": nid, "text": "nota persistente"})

        status, _, body = self.request("DELETE", f"/notes/{nid}")
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")

        status, _, _ = self.request("GET", f"/notes/{nid}")
        self.assertEqual(status, 404)

        status, _, _ = self.request("DELETE", f"/notes/{nid}")
        self.assertEqual(status, 404)

    def test_missing_and_non_numeric_note_ids(self) -> None:
        for method in ("GET", "DELETE"):
            for path in ("/notes/999", "/notes/abc", "/notes/-1", "/notes/1/2", "/notes/"):
                with self.subTest(method=method, path=path):
                    status, _, _ = self.request(method, path)
                    self.assertEqual(status, 404)

    def test_unsupported_methods(self) -> None:
        cases = [
            ("PUT", "/notes", b'{"text": "x"}'),
            ("PATCH", "/notes", b'{"text": "x"}'),
            ("OPTIONS", "/notes", None),
            ("PUT", "/notes/1", b'{"text": "x"}'),
            ("PATCH", "/notes/1", b'{"text": "x"}'),
        ]
        for method, path, body in cases:
            with self.subTest(method=method, path=path):
                status, _, _ = self.request(
                    method,
                    path,
                    body=body,
                    headers={"Content-Type": "application/json"} if body else {},
                )
                self.assertEqual(status, 405)

    def test_post_notes_validation_errors(self) -> None:
        # 415 Content-Type errato o assente
        for headers in ({}, {"Content-Type": "text/plain"}):
            with self.subTest(headers=headers):
                status, _, _ = self.request("POST", "/notes", body=b'{"text": "ok"}', headers=headers)
                self.assertEqual(status, 415)

        # 400 JSON malformato o campo text assente / non stringa
        bad_bodies = [
            b"{bad json",
            b"[1, 2, 3]",
            b'"solo stringa"',
            b"{}",
            b'{"other": "value"}',
            b'{"text": 123}',
            b'{"text": null}',
            b'{"text": true}',
            b'{"text": ["a"]}',
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                status, _, _ = self.request(
                    "POST",
                    "/notes",
                    body=body,
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(status, 400)

    def test_concurrency_many_clients(self) -> None:
        num_clients = 16
        per_client = 20
        errors: list[BaseException] = []
        created_ids: list[int] = []
        ids_lock = threading.Lock()
        barrier = threading.Barrier(num_clients)

        def worker(cid: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for i in range(per_client):
                    text = f"nota_{cid}_{i}"
                    status, _, body = self.request(
                        "POST",
                        "/notes",
                        body=json.dumps({"text": text}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    if status != 201:
                        raise AssertionError(f"POST atteso 201, ricevuto {status}")
                    nid = json.loads(body)["id"]
                    with ids_lock:
                        created_ids.append(nid)

                    status, _, get_body = self.request("GET", f"/notes/{nid}")
                    if status != 200 or json.loads(get_body) != {"id": nid, "text": text}:
                        raise AssertionError(f"GET mismatch per id={nid}: {status} {get_body!r}")

                    if i % 2 == 0:
                        del_status, _, _ = self.request("DELETE", f"/notes/{nid}")
                        if del_status != 204:
                            raise AssertionError(f"DELETE atteso 204, ricevuto {del_status}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(cid,)) for cid in range(num_clients)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(errors, [])
        self.assertEqual(len(created_ids), num_clients * per_client)
        self.assertEqual(len(set(created_ids)), num_clients * per_client)


if __name__ == "__main__":
    unittest.main(verbosity=2)
