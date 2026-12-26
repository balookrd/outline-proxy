#!/usr/bin/env python3
"""Unit tests for the threshold DPI injector (stdlib only)."""

import socket
import threading
import time
import unittest

from injector import InjectorConfig, ThresholdInjector, load_config


class TcpEchoServer:
    def __init__(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self.port = self._listener.getsockname()[1]
        self.received = bytearray()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        self._listener.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except (TimeoutError, socket.timeout):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(2.0)
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                self.received.extend(data)
                conn.sendall(data)
        except (ConnectionError, TimeoutError, socket.timeout):
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self._listener.close()


class UdpEchoServer:
    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.received = bytearray()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except (TimeoutError, socket.timeout):
                continue
            self.received.extend(data)
            self._sock.sendto(data, addr)

    def close(self) -> None:
        self._stop.set()
        self._sock.close()


class InjectorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tcp_backend = TcpEchoServer()
        self.udp_backend = UdpEchoServer()
        self._injectors: list[ThresholdInjector] = []

    def tearDown(self) -> None:
        for inj in self._injectors:
            inj.close()
        self.tcp_backend.close()
        self.udp_backend.close()

    def start_injector(self, **kwargs) -> ThresholdInjector:
        cfg = InjectorConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=self.tcp_backend.port,
            **kwargs,
        )
        inj = ThresholdInjector(cfg, udp_backend_port=self.udp_backend.port)
        inj.start()
        self._injectors.append(inj)
        return inj

    def tcp_roundtrip(self, port: int, payload: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.settimeout(0.5)
            s.sendall(payload)
            got = bytearray()
            deadline = time.time() + 2.0
            try:
                while len(got) < len(payload) and time.time() < deadline:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got.extend(chunk)
            except (ConnectionError, TimeoutError, socket.timeout):
                pass
            return bytes(got)

    def test_tcp_below_threshold_passes(self) -> None:
        inj = self.start_injector(cut_tcp_bytes=1024)
        payload = b"a" * 100
        self.assertEqual(self.tcp_roundtrip(inj.tcp_port, payload), payload)
        self.assertEqual(bytes(self.tcp_backend.received), payload)

    def test_tcp_cut_after_byte_threshold(self) -> None:
        inj = self.start_injector(cut_tcp_bytes=1024)
        payload = b"b" * 8192
        got = self.tcp_roundtrip(inj.tcp_port, payload)
        self.assertLess(len(got), len(payload))
        self.assertLessEqual(len(self.tcp_backend.received), 4096)

    def test_tcp_cut_after_time_threshold(self) -> None:
        inj = self.start_injector(cut_tcp_seconds=0.3)
        with socket.create_connection(("127.0.0.1", inj.tcp_port), timeout=3) as s:
            s.settimeout(0.5)
            s.sendall(b"hello")
            self.assertEqual(s.recv(64), b"hello")
            time.sleep(0.6)
            with self.assertRaises((ConnectionError, TimeoutError, socket.timeout)):
                s.sendall(b"after-cut")
                s.recv(64)

    def test_tcp_zero_thresholds_never_cut(self) -> None:
        inj = self.start_injector(cut_tcp_bytes=0, cut_tcp_seconds=0.0)
        payload = b"c" * 16384
        self.assertEqual(self.tcp_roundtrip(inj.tcp_port, payload), payload)

    def udp_roundtrip(
        self, sock: socket.socket, port: int, payload: bytes, timeout: float = 0.5
    ) -> bytes | None:
        sock.settimeout(timeout)
        sock.sendto(payload, ("127.0.0.1", port))
        try:
            data, _ = sock.recvfrom(65535)
            return data
        except (TimeoutError, socket.timeout):
            return None

    def test_udp_below_threshold_passes(self) -> None:
        inj = self.start_injector(cut_udp_bytes=1024)
        payload = b"d" * 32
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            self.assertEqual(self.udp_roundtrip(s, inj.udp_port, payload), payload)

    def test_udp_cut_after_byte_threshold(self) -> None:
        inj = self.start_injector(cut_udp_bytes=64)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            self.assertEqual(self.udp_roundtrip(s, inj.udp_port, b"e" * 16), b"e" * 16)
            self.assertEqual(self.udp_roundtrip(s, inj.udp_port, b"e" * 16), b"e" * 16)
            self.assertIsNone(self.udp_roundtrip(s, inj.udp_port, b"e" * 16))

    def test_udp_cut_after_time_threshold(self) -> None:
        inj = self.start_injector(cut_udp_seconds=0.3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            self.assertEqual(self.udp_roundtrip(s, inj.udp_port, b"f" * 8), b"f" * 8)
            time.sleep(0.6)
            self.assertIsNone(self.udp_roundtrip(s, inj.udp_port, b"f" * 8))

    def test_udp_blackhole_drops_everything_after_enable(self) -> None:
        inj = self.start_injector()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            self.assertEqual(self.udp_roundtrip(s, inj.udp_port, b"g" * 8), b"g" * 8)
            inj.blackhole_udp()
            self.assertIsNone(self.udp_roundtrip(s, inj.udp_port, b"g" * 8))

    def test_load_config_parses_env(self) -> None:
        cfg = load_config(
            {
                "LISTEN_HOST": "127.0.0.1",
                "LISTEN_PORT": "9443",
                "BACKEND_HOST": "srv",
                "BACKEND_PORT": "8443",
                "CUT_TCP_BYTES": "16384",
                "CUT_TCP_SECONDS": "0",
                "CUT_UDP_BYTES": "32768",
                "CUT_UDP_SECONDS": "1.5",
            }
        )
        self.assertEqual(cfg.listen_port, 9443)
        self.assertEqual(cfg.backend_host, "srv")
        self.assertEqual(cfg.cut_tcp_bytes, 16384)
        self.assertEqual(cfg.cut_udp_bytes, 32768)
        self.assertEqual(cfg.cut_udp_seconds, 1.5)


if __name__ == "__main__":
    unittest.main()
