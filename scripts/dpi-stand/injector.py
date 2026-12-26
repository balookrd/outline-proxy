#!/usr/bin/env python3
"""Threshold DPI injector for the OWF DPI stand.

TCP: forwards bytes both ways, then closes both sockets with RST once the
connection transfers `CUT_TCP_BYTES` bytes or lives `CUT_TCP_SECONDS` seconds.
UDP: forwards datagrams per client flow, then stops forwarding both directions
once the flow transfers `CUT_UDP_BYTES` bytes or lives `CUT_UDP_SECONDS` seconds.

A threshold of 0 disables that cut. Stdlib only; runs in the stand container.
"""

from __future__ import annotations

import argparse
import os
import select
import signal
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Mapping


@dataclass
class InjectorConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 8443
    backend_host: str = "srv"
    backend_port: int = 8443
    cut_tcp_bytes: int = 0
    cut_tcp_seconds: float = 0.0
    cut_udp_bytes: int = 0
    cut_udp_seconds: float = 0.0
    control_port: int = 0


def load_config(env: Mapping[str, str]) -> InjectorConfig:
    def _int(name: str, default: int) -> int:
        raw = env.get(name, "").strip()
        return int(raw) if raw else default

    def _float(name: str, default: float) -> float:
        raw = env.get(name, "").strip()
        return float(raw) if raw else default

    return InjectorConfig(
        listen_host=env.get("LISTEN_HOST", "0.0.0.0"),
        listen_port=_int("LISTEN_PORT", 8443),
        backend_host=env.get("BACKEND_HOST", "srv"),
        backend_port=_int("BACKEND_PORT", 8443),
        cut_tcp_bytes=_int("CUT_TCP_BYTES", 0),
        cut_tcp_seconds=_float("CUT_TCP_SECONDS", 0.0),
        cut_udp_bytes=_int("CUT_UDP_BYTES", 0),
        cut_udp_seconds=_float("CUT_UDP_SECONDS", 0.0),
        control_port=_int("CONTROL_PORT", 0),
    )


def _rst_close(sock: socket.socket) -> None:
    """Close with SO_LINGER {1,0} so the peer sees a TCP RST, like a DPI reset."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _resolve(host: str, port: int, sock_type: int) -> tuple[int, tuple]:
    infos = socket.getaddrinfo(host, port, type=sock_type)
    if not infos:
        raise OSError(f"cannot resolve {host}:{port}")
    family, _, _, _, sockaddr = infos[0]
    return family, sockaddr


class ThresholdInjector:
    def __init__(
        self,
        cfg: InjectorConfig,
        *,
        udp_backend_port: int | None = None,
    ) -> None:
        self.cfg = cfg
        self.udp_backend_port = cfg.backend_port if udp_backend_port is None else udp_backend_port
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._tcp_listener: socket.socket | None = None
        self._udp_socket: socket.socket | None = None
        self._tcp_family, self._tcp_backend = _resolve(
            cfg.backend_host, cfg.backend_port, socket.SOCK_STREAM
        )
        self._udp_family, self._udp_backend = _resolve(
            cfg.backend_host, self.udp_backend_port, socket.SOCK_DGRAM
        )
        self.tcp_port = 0
        self.udp_port = 0
        self.control_port = cfg.control_port
        self._udp_flows: dict[tuple, dict] = {}
        self._udp_all_cut = False
        self._control_listener: socket.socket | None = None

    def start(self) -> None:
        self._tcp_listener = socket.socket(self._tcp_family, socket.SOCK_STREAM)
        self._tcp_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp_listener.bind((self.cfg.listen_host, self.cfg.listen_port))
        self._tcp_listener.listen(128)
        self._tcp_listener.settimeout(0.2)
        self.tcp_port = self._tcp_listener.getsockname()[1]

        self._udp_socket = socket.socket(self._udp_family, socket.SOCK_DGRAM)
        self._udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._udp_socket.bind((self.cfg.listen_host, self.cfg.listen_port))
        self.udp_port = self._udp_socket.getsockname()[1]

        tcp_thread = threading.Thread(target=self._accept_loop, name="dpi-tcp", daemon=True)
        udp_thread = threading.Thread(target=self._udp_loop, name="dpi-udp", daemon=True)
        self._threads = [tcp_thread, udp_thread]
        if self.cfg.control_port:
            control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            control.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            control.bind((self.cfg.listen_host, self.cfg.control_port))
            control.listen(8)
            control.settimeout(0.2)
            self._control_listener = control
            control_thread = threading.Thread(
                target=self._control_loop, name="dpi-control", daemon=True
            )
            self._threads.append(control_thread)
            control_thread.start()
        tcp_thread.start()
        udp_thread.start()
        print(
            f"dpi-injector: tcp :{self.tcp_port} -> {self.cfg.backend_host}:{self.cfg.backend_port}, "
            f"udp :{self.udp_port} -> {self.cfg.backend_host}:{self.udp_backend_port}, "
            f"tcp_cut={self.cfg.cut_tcp_bytes}B/{self.cfg.cut_tcp_seconds}s, "
            f"udp_cut={self.cfg.cut_udp_bytes}B/{self.cfg.cut_udp_seconds}s",
            file=sys.stderr,
            flush=True,
        )

    def blackhole_udp(self) -> None:
        """Drop every UDP datagram from now on (used to force an h3 dial fallback)."""
        if not self._udp_all_cut:
            self._udp_all_cut = True
            print(
                "dpi-injector: BLACKHOLE udp all flows",
                file=sys.stderr,
                flush=True,
            )

    def _control_loop(self) -> None:
        assert self._control_listener is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._control_listener.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with conn:
                try:
                    data = conn.recv(128).decode("utf-8", "replace").strip()
                except OSError:
                    continue
                if data == "blackhole-udp":
                    self.blackhole_udp()
                    conn.sendall(b"ok\n")
                else:
                    conn.sendall(b"err\n")

    def close(self) -> None:
        self._stop.set()
        if self._control_listener is not None:
            try:
                self._control_listener.close()
            except OSError:
                pass
        if self._tcp_listener is not None:
            try:
                self._tcp_listener.close()
            except OSError:
                pass
        if self._udp_socket is not None:
            try:
                self._udp_socket.close()
            except OSError:
                pass
        for flow in list(self._udp_flows.values()):
            try:
                flow["sock"].close()
            except OSError:
                pass
        self._udp_flows.clear()
        for thread in self._threads:
            thread.join(timeout=1.0)

    # ── TCP ────────────────────────────────────────────────────────────────

    def _accept_loop(self) -> None:
        assert self._tcp_listener is not None
        while not self._stop.is_set():
            try:
                client, addr = self._tcp_listener.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_tcp,
                args=(client, addr),
                name="dpi-tcp-conn",
                daemon=True,
            ).start()

    def _handle_tcp(self, client: socket.socket, addr: tuple) -> None:
        try:
            backend = socket.socket(self._tcp_family, socket.SOCK_STREAM)
            backend.settimeout(5.0)
            backend.connect(self._tcp_backend)
        except OSError as exc:
            print(f"dpi-injector: tcp connect failed for {addr}: {exc}", file=sys.stderr, flush=True)
            client.close()
            return

        started = time.monotonic()
        total = 0
        client.setblocking(True)
        backend.setblocking(True)
        open_sides = {client, backend}
        try:
            while open_sides and not self._stop.is_set():
                now = time.monotonic()
                if self.cfg.cut_tcp_seconds > 0 and now - started >= self.cfg.cut_tcp_seconds:
                    print(
                        f"dpi-injector: CUT tcp {addr} time={now - started:.2f}s bytes={total}",
                        file=sys.stderr,
                        flush=True,
                    )
                    _rst_close(client)
                    _rst_close(backend)
                    return
                timeout = 0.05
                if self.cfg.cut_tcp_seconds > 0:
                    timeout = min(timeout, max(0.005, self.cfg.cut_tcp_seconds - (now - started)))
                readable, _, _ = select.select(list(open_sides), [], [], timeout)
                for sock in readable:
                    if sock is client:
                        peer = backend
                    else:
                        peer = client
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        open_sides.discard(sock)
                        try:
                            peer.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    cut = False
                    if (
                        sock is client
                        and self.cfg.cut_tcp_bytes > 0
                        and total + len(data) >= self.cfg.cut_tcp_bytes
                    ):
                        allowed = self.cfg.cut_tcp_bytes - total
                        if allowed > 0:
                            try:
                                peer.sendall(data[:allowed])
                            except OSError:
                                pass
                        total = self.cfg.cut_tcp_bytes
                        cut = True
                    else:
                        try:
                            peer.sendall(data)
                        except OSError:
                            open_sides.clear()
                            break
                        total += len(data)
                        if (
                            sock is client
                            and self.cfg.cut_tcp_bytes > 0
                            and total >= self.cfg.cut_tcp_bytes
                        ):
                            cut = True
                    if cut:
                        print(
                            f"dpi-injector: CUT tcp {addr} bytes={total} "
                            f"elapsed={time.monotonic() - started:.2f}s",
                            file=sys.stderr,
                            flush=True,
                        )
                        _rst_close(client)
                        _rst_close(backend)
                        return
        finally:
            for sock in (client, backend):
                try:
                    sock.close()
                except OSError:
                    pass

    # ── UDP ────────────────────────────────────────────────────────────────

    def _udp_loop(self) -> None:
        assert self._udp_socket is not None
        listen = self._udp_socket
        # client addr -> {sock, started, bytes, cut}
        flows = self._udp_flows
        sock_to_client: dict[socket.socket, tuple] = {}
        last_cleanup = time.monotonic()

        while not self._stop.is_set():
            now = time.monotonic()
            for client_addr, flow in list(flows.items()):
                elapsed = now - flow["started"]
                if self.cfg.cut_udp_seconds > 0 and not flow["cut"] and elapsed >= self.cfg.cut_udp_seconds:
                    flow["cut"] = True
                    print(
                        f"dpi-injector: CUT udp {client_addr} time={elapsed:.2f}s bytes={flow['bytes']}",
                        file=sys.stderr,
                        flush=True,
                    )
                if flow["cut"] and elapsed > self.cfg.cut_udp_seconds + 60.0:
                    sock_to_client.pop(flow["sock"], None)
                    flow["sock"].close()
                    flows.pop(client_addr, None)
            if now - last_cleanup > 30.0:
                last_cleanup = now
                for client_addr, flow in list(flows.items()):
                    if flow["cut"] and now - flow["started"] > 120.0:
                        sock_to_client.pop(flow["sock"], None)
                        flow["sock"].close()
                        flows.pop(client_addr, None)

            watch = [listen, *sock_to_client.keys()]
            try:
                readable, _, _ = select.select(watch, [], [], 0.05)
            except (OSError, ValueError):
                continue
            for sock in readable:
                if sock is listen:
                    try:
                        data, client_addr = listen.recvfrom(65535)
                    except OSError:
                        continue
                    if self._udp_all_cut:
                        continue
                    flow = flows.get(client_addr)
                    if flow is None:
                        try:
                            upstream = socket.socket(self._udp_family, socket.SOCK_DGRAM)
                            upstream.setblocking(True)
                            upstream.connect(self._udp_backend)
                        except OSError as exc:
                            print(
                                f"dpi-injector: udp upstream failed for {client_addr}: {exc}",
                                file=sys.stderr,
                                flush=True,
                            )
                            continue
                        flow = {
                            "sock": upstream,
                            "started": time.monotonic(),
                            "bytes": 0,
                            "cut": False,
                        }
                        flows[client_addr] = flow
                        sock_to_client[upstream] = client_addr
                    if flow["cut"]:
                        continue
                    if (
                        self.cfg.cut_udp_bytes > 0
                        and flow["bytes"] >= self.cfg.cut_udp_bytes
                    ):
                        flow["cut"] = True
                        print(
                            f"dpi-injector: CUT udp {client_addr} bytes={flow['bytes']}",
                            file=sys.stderr,
                            flush=True,
                        )
                        continue
                    try:
                        flow["sock"].send(data)
                    except OSError:
                        continue
                    flow["bytes"] += len(data)
                    if (
                        self.cfg.cut_udp_bytes > 0
                        and flow["bytes"] >= self.cfg.cut_udp_bytes
                    ):
                        # The crossing datagram is delivered; later datagrams hit the cut
                        # check above, and every following response is dropped.
                        pass
                else:
                    client_addr = sock_to_client.get(sock)
                    if client_addr is None:
                        continue
                    flow = flows.get(client_addr)
                    if flow is None:
                        continue
                    try:
                        data = sock.recv(65535)
                    except OSError:
                        continue
                    if flow["cut"] or self._udp_all_cut:
                        continue
                    try:
                        listen.sendto(data, client_addr)
                    except OSError:
                        continue
                    flow["bytes"] += len(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Threshold DPI injector")
    parser.add_argument("--check", action="store_true", help="validate config and exit")
    args = parser.parse_args()
    cfg = load_config(os.environ)
    if args.check:
        print(f"dpi-injector config ok: {cfg}")
        return 0
    injector = ThresholdInjector(cfg)
    injector.start()

    def _stop(_signum, _frame):
        injector.close()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        injector.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
