#!/usr/bin/env python3
"""Send UDP datagrams through the stand TUN and read their echoes (stdlib only).

Run inside the dpi-cli container after tun0 is configured:
    python3 /tun_udp.py <echo_ip> <echo_port> [bind_ip] [payload]
    python3 /tun_udp.py <echo_ip> <echo_port> --flows 40 --payload-size 4096 --hold 1
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading
import time


def one_flow(args, idx: int) -> bool:
    bind_ip = args.bind_ip
    if args.flows > 1:
        payload = (f"flow-{idx}-" + "p" * args.payload_size).encode()[: args.payload_size]
    else:
        payload = args.payload.encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((bind_ip, 0))
        sock.settimeout(args.timeout)
        sock.sendto(payload, (args.echo_ip, args.echo_port))
        ok = False
        try:
            data, addr = sock.recvfrom(65535)
            ok = data == payload
            if not ok:
                print(f"tun-udp: flow {idx} echo mismatch from {addr}", file=sys.stderr)
        except (TimeoutError, socket.timeout):
            print(f"tun-udp: flow {idx} no echo before timeout", file=sys.stderr)
        if args.hold > 0:
            time.sleep(args.hold)
        return ok


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("echo_ip")
    parser.add_argument("echo_port", type=int)
    parser.add_argument("bind_ip", nargs="?", default="10.0.0.2")
    parser.add_argument("payload", nargs="?", default="tun-idle-flow")
    parser.add_argument("--flows", type=int, default=1)
    parser.add_argument("--payload-size", type=int, default=4096)
    parser.add_argument("--hold", type=float, default=0.0)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()

    if args.flows == 1:
        ok = one_flow(args, 0)
        print(f"tun-udp: {'echo ok' if ok else 'no echo'}", flush=True)
        return 0 if ok else 1

    results = [False] * args.flows
    threads = []
    for i in range(args.flows):
        t = threading.Thread(target=lambda i=i: results.__setitem__(i, one_flow(args, i)))
        t.start()
        threads.append(t)
    for t in threads:
        t.join(args.timeout + args.hold + 5.0)
    ok_count = sum(1 for r in results if r)
    print(f"tun-udp: {ok_count}/{args.flows} flows echoed", flush=True)
    # After a cut some flows legitimately lose their echo; success is not required.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
