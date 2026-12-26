#!/usr/bin/env python3
"""Scenario driver for the OWF DPI threshold stand (stdlib only).

Runs from the host against the published SOCKS port and stand VictoriaMetrics.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

UPLINK = "srv-bad"
CLIENT_INSTANCE = "cli"
SERVER_INSTANCE = "srv"


class StandError(AssertionError):
    pass


def vm_query(vm_url: str, expr: str) -> list[dict]:
    url = f"{vm_url}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    with urllib.request.urlopen(url, timeout=10) as resp:
        payload = json.load(resp)
    if payload.get("status") != "success":
        raise StandError(f"VM query failed: {expr}: {payload}")
    return payload["data"]["result"]


def vm_scalar(vm_url: str, expr: str) -> float:
    result = vm_query(vm_url, expr)
    if not result:
        return 0.0
    return float(result[0]["value"][1])


def wait_for(desc: str, timeout: float, predicate, interval: float = 0.5):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:  # noqa: BLE001 - retry until timeout
            last = exc
        time.sleep(interval)
    raise StandError(f"timeout waiting for {desc} (last={last!r})")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise StandError("SOCKS connection closed early")
        data.extend(chunk)
    return bytes(data)


def socks5_connect(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    timeout: float = 8.0,
) -> socket.socket:
    sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            raise StandError("SOCKS5 auth failed")
        host_b = target_host.encode()
        sock.sendall(
            b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port)
        )
        head = recv_exact(sock, 4)
        if head[1] != 0:
            raise StandError(f"SOCKS5 CONNECT failed: {head!r}")
        atyp = head[3]
        if atyp == 1:
            recv_exact(sock, 4 + 2)
        elif atyp == 3:
            ln = recv_exact(sock, 1)[0]
            recv_exact(sock, ln + 2)
        elif atyp == 4:
            recv_exact(sock, 16 + 2)
        else:
            raise StandError(f"unexpected SOCKS5 ATYP {atyp}")
        return sock
    except Exception:
        sock.close()
        raise


def socks5_tcp_echo(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    payload: bytes,
    *,
    expect_echo: bool = True,
    timeout: float = 8.0,
) -> bytes:
    sock = socks5_connect(socks_host, socks_port, target_host, target_port, timeout)
    try:
        got = bytearray()
        deadline = time.time() + timeout
        # Stop-and-wait chunks keep OWF pre-OPEN_OK buffering bounded and let a
        # mid-stream injector cut land while the stream is actively echoing.
        chunk_size = 4096
        for off in range(0, len(payload), chunk_size):
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            chunk = payload[off : off + chunk_size]
            try:
                sock.settimeout(remaining)
                sock.sendall(chunk)
                echo = bytearray()
                while len(echo) < len(chunk):
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    data = sock.recv(len(chunk) - len(echo))
                    if not data:
                        break
                    echo.extend(data)
            except (ConnectionError, TimeoutError, socket.timeout):
                break
            got.extend(echo)
            if len(echo) < len(chunk):
                break
        result = bytes(got)
        if expect_echo and result != payload:
            raise StandError(
                f"TCP echo mismatch: got {len(result)}/{len(payload)} bytes"
            )
        return result
    finally:
        sock.close()


def socks5_udp_associate(
    socks_host: str, socks_port: int, timeout: float = 8.0
) -> tuple[socket.socket, tuple[str, int]]:
    ctrl = socket.create_connection((socks_host, socks_port), timeout=timeout)
    ctrl.settimeout(timeout)
    try:
        ctrl.sendall(b"\x05\x01\x00")
        if recv_exact(ctrl, 2) != b"\x05\x00":
            raise StandError("SOCKS5 UDP auth failed")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        head = recv_exact(ctrl, 4)
        if head[1] != 0:
            raise StandError(f"SOCKS5 UDP ASSOCIATE failed: {head!r}")
        atyp = head[3]
        if atyp == 1:
            ip = socket.inet_ntoa(recv_exact(ctrl, 4))
        elif atyp == 4:
            ip = socket.inet_ntop(socket.AF_INET6, recv_exact(ctrl, 16))
        else:
            raise StandError(f"unexpected SOCKS5 ATYP {atyp}")
        port = struct.unpack("!H", recv_exact(ctrl, 2))[0]
        relay_ip = socks_host if ip in ("0.0.0.0", "::") else ip
        return ctrl, (relay_ip, port)
    except Exception:
        ctrl.close()
        raise


def socks5_udp_roundtrip(
    udp: socket.socket,
    relay: tuple[str, int],
    target_host: str,
    target_port: int,
    payload: bytes,
    timeout: float = 2.0,
) -> bytes | None:
    host_b = target_host.encode()
    pkt = (
        b"\x00\x00\x00\x03"
        + bytes([len(host_b)])
        + host_b
        + struct.pack("!H", target_port)
        + payload
    )
    udp.settimeout(timeout)
    udp.sendto(pkt, relay)
    try:
        while True:
            data, _ = udp.recvfrom(65535)
            if data.endswith(payload):
                return data
    except (TimeoutError, socket.timeout):
        return None


def run_threads(count: int, fn, timeout: float = 15.0) -> list[object]:
    results: list[object] = [None] * count

    def _wrap(i: int) -> None:
        try:
            results[i] = fn(i)
        except Exception as exc:  # noqa: BLE001 - expected during cutoffs
            results[i] = exc

    threads = [threading.Thread(target=_wrap, args=(i,), daemon=True) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout)
    return results


def configure_tun(echo_ip: str) -> None:
    subprocess.run(
        [
            "sh",
            "-c",
            "for i in $(seq 1 50); do ip link show tun0 >/dev/null 2>&1 && break; sleep 0.1; done",
        ],
        check=True,
    )
    subprocess.run(["ip", "link", "set", "tun0", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "10.0.0.2/24", "dev", "tun0"], check=False)
    subprocess.run(["ip", "route", "replace", f"{echo_ip}/32", "dev", "tun0"], check=True)


def wait_metric_ge(vm_url: str, expr: str, threshold: float, timeout: float, desc: str) -> float:
    return wait_for(
        f"{desc} >= {threshold}",
        timeout,
        lambda: (lambda v: v if v >= threshold else None)(vm_scalar(vm_url, expr)),
        interval=0.5,
    )


def assert_no_dropped(vm_url: str) -> None:
    dropped = vm_scalar(
        vm_url,
        f'sum(outline_ws_owf_stream_close_total{{instance="{CLIENT_INSTANCE}",cause="dropped"}})',
    )
    if dropped != 0.0:
        raise StandError(f"unexpected dropped OWF stream closes: {dropped}")


def injector_blackhole_udp(host: str = "injector", port: int = 8444) -> None:
    last: Exception | None = None
    for _ in range(20):
        try:
            with socket.create_connection((host, port), timeout=2) as sock:
                sock.sendall(b"blackhole-udp\n")
                if sock.recv(32).strip() == b"ok":
                    return
        except OSError as exc:
            last = exc
        time.sleep(0.2)
    raise StandError(f"injector blackhole control failed: {last}")


def run_guardian_contract(guardian_dir: str, vm_url: str, mode: str) -> None:
    contract = os.path.join(guardian_dir, "dpi_stand_contract.py")
    if not os.path.isfile(contract):
        raise StandError(f"Guardian contract script not found: {contract}")
    env = os.environ.copy()
    env["PYTHONPATH"] = guardian_dir + os.pathsep + env.get("PYTHONPATH", "")
    cmd = [
        sys.executable,
        contract,
        "--vm-url",
        vm_url,
        "--scenario",
        mode,
        "--uplink",
        UPLINK,
    ]
    print("==> Guardian contract:", " ".join(cmd), flush=True)
    subprocess.run(cmd, env=env, check=True)


# ── scenarios ────────────────────────────────────────────────────────────────


def scenario_smoke(args) -> None:
    tcp = socks5_tcp_echo(
        args.socks_host, args.socks_port, "echo", 19001, b"dpi-stand-smoke-tcp"
    )
    if tcp != b"dpi-stand-smoke-tcp":
        raise StandError("smoke TCP echo failed")
    ctrl, relay = socks5_udp_associate(args.socks_host, args.socks_port)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            got = socks5_udp_roundtrip(
                udp, relay, "echo", 19002, b"dpi-stand-smoke-udp"
            )
            if got is None:
                raise StandError("smoke UDP echo failed")
    finally:
        ctrl.close()
    wait_metric_ge(
        args.vm_url,
        f'sum(outline_ws_owf_dial_total{{instance="{CLIENT_INSTANCE}",stage="ok",source="traffic"}})',  # noqa: E501
        1.0,
        15.0,
        "OWF dial for TCP+UDP",
    )
    assert_no_dropped(args.vm_url)
    print("smoke: TCP+UDP OWF echo via injector passed", flush=True)


def scenario_tcp_cutoff(args) -> None:
    flow_count = int(os.environ.get("DPI_STAND_FLOWS", "60"))
    warmup_flows = 2
    payload = b"x" * 262144

    def one_flow(_idx: int) -> None:
        # The injector RSTs the carrier after 64 KiB; the stream must not echo fully.
        socks5_tcp_echo(
            args.socks_host,
            args.socks_port,
            "echo",
            19001,
            payload,
            expect_echo=False,
            timeout=5.0,
        )

    client_broken_expr = (
        f'sum(outline_ws_owf_stream_close_total{{instance="{CLIENT_INSTANCE}",'
        f'cause=~"carrier_broken|protocol_reset"}})'
    )
    server_broken_expr = (
        f'sum(outline_ss_owf_session_close_total{{instance="{SERVER_INSTANCE}",'
        f'cause=~"carrier_broken|silent_eof|protocol_error"}})'
    )

    # Warmup establishes the first Prometheus sample of the labelled counters;
    # increase() over a fresh series only counts growth after that first sample.
    run_threads(warmup_flows, one_flow, timeout=20.0)
    wait_metric_ge(args.vm_url, client_broken_expr, 1.0, 20.0, "warmup client broken streams")
    wait_metric_ge(args.vm_url, server_broken_expr, 1.0, 20.0, "warmup server broken sessions")
    time.sleep(3.5)

    run_threads(flow_count - warmup_flows, one_flow, timeout=30.0)
    wait_metric_ge(
        args.vm_url,
        client_broken_expr,
        40.0,
        35.0,
        "client OWF broken streams",
    )
    wait_metric_ge(
        args.vm_url,
        server_broken_expr,
        20.0,
        35.0,
        "server OWF broken sessions",
    )
    wait_metric_ge(
        args.vm_url,
        f'sum(outline_ss_owf_session_close_total{{instance="{SERVER_INSTANCE}"}})',
        22.0,
        35.0,
        "server OWF total sessions",
    )
    wait_metric_ge(
        args.vm_url,
        f'sum(outline_ws_owf_stream_close_total{{instance="{CLIENT_INSTANCE}"}})',
        40.0,
        35.0,
        "client OWF total streams",
    )
    assert_no_dropped(args.vm_url)
    time.sleep(3.0)
    run_guardian_contract(args.guardian_dir, args.vm_url, "cutoff")
    print("tcp-cutoff: carrier break + Guardian cutoff contract passed", flush=True)


def scenario_udp_cutoff(args) -> None:
    flow_count = int(os.environ.get("DPI_STAND_FLOWS", "40"))
    if not args.echo_ip:
        raise StandError("--echo-ip is required for the udp-cutoff scenario")
    configure_tun(args.echo_ip)
    cmd = [
        sys.executable,
        "/tun_udp.py",
        args.echo_ip,
        "19002",
        "10.0.0.2",
        "--flows",
        str(flow_count),
        "--payload-size",
        "4096",
        "--hold",
        "3.5",
        "--timeout",
        "3.0",
    ]
    client_broken_expr = (
        f'sum(outline_ws_owf_stream_close_total{{instance="{CLIENT_INSTANCE}",'
        f'cause=~"carrier_broken|protocol_reset"}})'
    )
    server_broken_expr = (
        f'sum(outline_ss_owf_session_close_total{{instance="{SERVER_INSTANCE}",'
        f'cause=~"carrier_broken|silent_eof|protocol_error"}})'
    )

    # Warmup: two flows held past the UDP time threshold seed the first
    # Prometheus samples of the close counters, so later increase() is non-zero.
    warmup_cmd = [
        sys.executable,
        "/tun_udp.py",
        args.echo_ip,
        "19002",
        "10.0.0.2",
        "--flows",
        "2",
        "--payload-size",
        "1024",
        "--hold",
        "3.0",
        "--timeout",
        "3.0",
    ]
    print("==> TUN UDP warmup flows:", " ".join(warmup_cmd), flush=True)
    subprocess.run(warmup_cmd, check=True)
    wait_metric_ge(args.vm_url, client_broken_expr, 2.0, 20.0, "warmup client broken streams")
    wait_metric_ge(args.vm_url, server_broken_expr, 2.0, 20.0, "warmup server broken sessions")
    time.sleep(3.5)

    print("==> TUN UDP/QUIC cutoff flows:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)
    wait_metric_ge(
        args.vm_url,
        client_broken_expr,
        20.0,
        45.0,
        "client OWF broken streams (h3 cutoff)",
    )
    wait_metric_ge(
        args.vm_url,
        server_broken_expr,
        20.0,
        45.0,
        "server OWF broken sessions (h3 cutoff)",
    )
    wait_metric_ge(
        args.vm_url,
        f'sum(outline_ss_owf_session_close_total{{instance="{SERVER_INSTANCE}"}})',
        22.0,
        45.0,
        "server OWF total sessions (h3 cutoff)",
    )
    assert_no_dropped(args.vm_url)
    # Latch the injector into UDP blackhole so the follow-up h3 dial fails and
    # the client records the h3 -> h2 ladder fallback before opening TCP h2.
    injector_blackhole_udp()
    # A follow-up flow after the blackholed QUIC carrier exercises the h3 -> h2 ladder.
    try:
        subprocess.run(
            [
                sys.executable,
                "/tun_udp.py",
                args.echo_ip,
                "19002",
                "10.0.0.2",
                "--timeout",
                "3.0",
            ],
            check=False,
            timeout=15,
        )
    except Exception as exc:  # noqa: BLE001 - fallback may take one rung
        print(f"post-cutoff dial note: {exc}", flush=True)
    fallback_expr = (
        f'sum(outline_ws_owf_fallback_total{{instance="{CLIENT_INSTANCE}",uplink="{UPLINK}"}})'
    )
    fallback = wait_for(
        "OWF h3->h2 fallback metric",
        10.0,
        lambda: (lambda v: v if v >= 1.0 else None)(vm_scalar(args.vm_url, fallback_expr)),
        interval=0.5,
    )
    print(f"udp-cutoff: client fallback_total={fallback}", flush=True)
    if fallback < 1.0:
        print(
            "fallback series:",
            vm_query(args.vm_url, "outline_ws_owf_fallback_total"),
            flush=True,
        )
        raise StandError("expected an OWF h3->h2 fallback after UDP cutoff")
    run_guardian_contract(args.guardian_dir, args.vm_url, "cutoff")
    print("udp-cutoff: QUIC blackhole + fallback + Guardian cutoff contract passed", flush=True)


def scenario_idle(args) -> None:
    if not args.echo_ip:
        raise StandError("--echo-ip is required for the idle scenario")
    configure_tun(args.echo_ip)
    cmd = [
        sys.executable,
        "/tun_udp.py",
        args.echo_ip,
        "19002",
    ]
    print("==> TUN idle UDP flow:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)
    # [tun] idle_timeout_secs = 5, but the TUN UDP cleanup loop ticks every 30 s
    # (TUN_FLOW_CLEANUP_INTERVAL); wait past one full sweep plus scrape.
    wait_metric_ge(
        args.vm_url,
        f'sum(outline_ws_owf_stream_close_total{{instance="{CLIENT_INSTANCE}",cause="client_cancel"}})',
        1.0,
        45.0,
        "client client_cancel close",
    )
    wait_metric_ge(
        args.vm_url,
        f'sum(outline_ss_owf_session_close_total{{instance="{SERVER_INSTANCE}",cause="client_reset"}})',
        1.0,
        45.0,
        "server client_reset close",
    )
    assert_no_dropped(args.vm_url)
    server_broken = vm_scalar(
        args.vm_url,
        f'sum(outline_ss_owf_session_close_total{{instance="{SERVER_INSTANCE}",cause=~"carrier_broken|silent_eof|protocol_error"}})',
    )
    if server_broken != 0.0:
        raise StandError(f"idle close must not be a carrier break, got {server_broken}")
    time.sleep(3.0)
    run_guardian_contract(args.guardian_dir, args.vm_url, "idle")
    print("idle: client_cancel/client_reset + non-DPI Guardian contract passed", flush=True)


SCENARIOS = {
    "smoke": scenario_smoke,
    "tcp-cutoff": scenario_tcp_cutoff,
    "udp-cutoff": scenario_udp_cutoff,
    "idle": scenario_idle,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="OWF DPI threshold stand scenarios")
    parser.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    parser.add_argument("--vm-url", required=True)
    parser.add_argument("--socks-host", default="127.0.0.1")
    parser.add_argument("--socks-port", type=int, required=True)
    parser.add_argument("--echo-ip", default="")
    parser.add_argument("--guardian-dir", default="")
    args = parser.parse_args()
    if args.scenario in ("tcp-cutoff", "udp-cutoff", "idle") and not args.guardian_dir:
        parser.error("--guardian-dir is required for cutoff/idle scenarios")
    SCENARIOS[args.scenario](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
