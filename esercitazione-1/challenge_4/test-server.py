import asyncio
import hashlib
import logging
import os
import subprocess
import unittest

from aioquic.asyncio import QuicConnectionProtocol, connect as quic_connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, QuicEvent

from server import DEFAULT_CERT, DualStackHTTP3Server, build_response

logging.getLogger("http3_server").setLevel(logging.CRITICAL)


class H3TestClient(QuicConnectionProtocol):
    """Client HTTP/3 minimale per inviare stream paralleli sulla stessa connessione QUIC."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http: H3Connection | None = None
        self._waiters: dict[int, asyncio.Future[tuple[int, bytes]]] = {}
        self._responses: dict[int, tuple[int, bytearray]] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ProtocolNegotiated) or self._http is None:
            self._http = H3Connection(self._quic)

        for http_event in self._http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                if not http_event.is_trailers:
                    status = 0
                    for name, value in http_event.headers:
                        if name == b":status":
                            status = int(value.decode("ascii"))
                            break
                    self._responses[http_event.stream_id] = (status, bytearray())
                if http_event.stream_ended:
                    self._resolve(http_event.stream_id)
            elif isinstance(http_event, DataReceived):
                entry = self._responses.get(http_event.stream_id)
                if entry is not None and http_event.data:
                    entry[1].extend(http_event.data)
                if http_event.stream_ended:
                    self._resolve(http_event.stream_id)

    def _resolve(self, stream_id: int) -> None:
        entry = self._responses.pop(stream_id, None)
        fut = self._waiters.pop(stream_id, None)
        if entry is not None and fut is not None and not fut.done():
            fut.set_result((entry[0], bytes(entry[1])))

    async def request(self, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
        assert self._http is not None
        stream_id = self._quic.get_next_available_stream_id()
        fut: asyncio.Future[tuple[int, bytes]] = asyncio.get_running_loop().create_future()
        self._waiters[stream_id] = fut

        headers = [
            (b":method", method.encode("ascii")),
            (b":scheme", b"https"),
            (b":authority", b"server.netsec.lab"),
            (b":path", path.encode("ascii")),
        ]
        if body:
            headers.append((b"content-length", str(len(body)).encode("ascii")))

        self._http.send_headers(stream_id=stream_id, headers=headers, end_stream=not body)
        if body:
            self._http.send_data(stream_id=stream_id, data=body, end_stream=True)
        self.transmit()
        return await fut


def run_curl(
    port: int,
    http_flag: str,
    path: str,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Esegue curl contro server.netsec.lab:<port> verificando il certificato self-signed."""
    cmd = [
        "curl",
        "-sS",
        "-i",
        http_flag,
        "--cacert",
        str(DEFAULT_CERT),
        "--resolve",
        f"server.netsec.lab:{port}:127.0.0.1",
        "-X",
        method,
    ]
    if body is not None:
        cmd.extend(["--data-binary", "@-"])
    cmd.append(f"https://server.netsec.lab:{port}{path}")

    proc = subprocess.run(cmd, input=body, capture_output=True, check=True, timeout=15)
    raw = proc.stdout
    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    while idx != -1:
        head = raw[:idx]
        first_line = head.split(b"\r\n", 1)[0]
        if b" 100 " in first_line:
            raw = raw[idx + len(sep) :]
            idx = raw.find(sep)
            continue
        break
    else:
        raise AssertionError(f"Risposta HTTP malformata da curl: {raw!r}")

    head_bytes = raw[:idx]
    resp_body = raw[idx + len(sep) :]
    head_lines = head_bytes.decode("latin-1").split("\r\n")
    status = int(head_lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, resp_body


class TestDualStackHTTP3(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = DualStackHTTP3Server(host="127.0.0.1", port=0)
        self.port = await self.server.start()

    async def asyncTearDown(self) -> None:
        await self.server.close()

    async def test_default_alt_svc_header_format_for_4433(self) -> None:
        status, headers, body = build_response("GET", "/", "HTTP/1.1", "", over_tcp=True, alt_port=4433)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertIn(("alt-svc", 'h3=":4433"'), headers)

    async def test_curl_http11_endpoints(self) -> None:
        status, headers, body = await asyncio.to_thread(run_curl, self.port, "--http1.1", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers.get("alt-svc"), f'h3=":{self.port}"')

        status, _, body = await asyncio.to_thread(run_curl, self.port, "--http1.1", "/proto")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"HTTP/1.1")

        payload = b"hello-http11-" + os.urandom(32 * 1024)
        expected = hashlib.sha256(payload).hexdigest().encode("ascii")
        status, _, body = await asyncio.to_thread(
            run_curl, self.port, "--http1.1", "/hash", "POST", payload
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, expected)

    async def test_curl_http2_endpoints(self) -> None:
        status, headers, body = await asyncio.to_thread(run_curl, self.port, "--http2", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers.get("alt-svc"), f'h3=":{self.port}"')

        status, _, body = await asyncio.to_thread(run_curl, self.port, "--http2", "/proto")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"HTTP/2")

        payload = os.urandom(256 * 1024)
        expected = hashlib.sha256(payload).hexdigest().encode("ascii")
        status, _, body = await asyncio.to_thread(
            run_curl, self.port, "--http2", "/hash", "POST", payload
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, expected)

    async def test_curl_http3_endpoints(self) -> None:
        status, _, body = await asyncio.to_thread(run_curl, self.port, "--http3-only", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

        status, _, body = await asyncio.to_thread(run_curl, self.port, "--http3-only", "/proto")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"HTTP/3")

        payload = os.urandom(256 * 1024)
        expected = hashlib.sha256(payload).hexdigest().encode("ascii")
        status, _, body = await asyncio.to_thread(
            run_curl, self.port, "--http3-only", "/hash", "POST", payload
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, expected)

    async def test_parallel_quic_streams_256kb_same_connection(self) -> None:
        config = QuicConfiguration(
            alpn_protocols=H3_ALPN,
            is_client=True,
            server_name="server.netsec.lab",
            max_data=16 * 1024 * 1024,
            max_stream_data=2 * 1024 * 1024,
        )
        config.load_verify_locations(cafile=str(DEFAULT_CERT))

        payloads = [os.urandom(256 * 1024) for _ in range(12)]
        expected_hashes = [hashlib.sha256(p).hexdigest().encode("ascii") for p in payloads]

        async with quic_connect(
            "127.0.0.1",
            self.port,
            configuration=config,
            create_protocol=H3TestClient,
        ) as client:
            assert isinstance(client, H3TestClient)
            proto_status, proto_body = await client.request("GET", "/proto")
            self.assertEqual(proto_status, 200)
            self.assertEqual(proto_body, b"HTTP/3")

            results = await asyncio.gather(
                *(client.request("POST", "/hash", payload) for payload in payloads)
            )
            for idx, (status, body) in enumerate(results):
                with self.subTest(stream=idx):
                    self.assertEqual(status, 200)
                    self.assertEqual(body, expected_hashes[idx])


if __name__ == "__main__":
    unittest.main(verbosity=2)
