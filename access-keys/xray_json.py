#!/usr/bin/env python3
"""Build Xray-JSON subscriptions that balance across the cloud entry nodes.

Renders the document only. Config parsing lives in `config_model` and file
writing in `generate_keys`, so this module stays free of I/O.
"""

from __future__ import annotations

import ipaddress
import os
from collections import Counter
from collections.abc import Sequence

from config_model import ServerConfig, User, endpoints_of_kind
from uri import host_short_label


DEFAULT_NODES: tuple[str, ...] = tuple(
    os.getenv("OUTLINE_FLEET_NODES", "cloud1.example.com,cloud2.example.com").split(",")
)
PORT = 443


def node_tag(node: str) -> str:
    """cloud1.example.com -> cloud1; IPv4/IPv6 preserved. Also the balancer's selector prefix."""
    return host_short_label(node)


def _split_node_host_port(node: str) -> tuple[str, int]:
    """Split optional `:port` and strip brackets around IPv6 literals."""
    raw = node.strip()
    if raw.startswith("["):
        closing = raw.find("]")
        if closing != -1:
            addr = raw[1:closing]
            rest = raw[closing + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return addr, int(rest[1:])
            return addr, PORT
    head, sep, tail = raw.rpartition(":")
    if sep and ":" not in head and tail.isdigit():
        return head, int(tail)
    return raw, PORT


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _tls_settings(host: str, alpn: list[str]) -> dict:
    if _is_ip_literal(host):
        return {"alpn": alpn, "fingerprint": "chrome"}
    return {"serverName": host, "alpn": alpn, "fingerprint": "chrome"}


def _format_xhttp_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _vless_outbound(tag: str, host: str, port: int, vless_id: str, stream: dict) -> dict:
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [{"id": vless_id, "encryption": "none", "level": 0}],
                }
            ]
        },
        "streamSettings": stream,
    }


_XHTTP_LEGS: tuple[tuple[str, str, str], ...] = (
    ("h3", "stream-one", "xhttp-h3"),
    ("h2", "stream-one", "xhttp-h2"),
    ("http/1.1", "packet-up", "xhttp-h1"),
)


def build_outbounds(
    vless_id: str,
    xhttp_path: str | None,
    nodes: Sequence[str],
    *,
    alpn_has_h3: bool = True,
) -> list[dict]:
    """Six XHTTP proxy legs across two axes — node and HTTP version — then direct/block.

    ALPN is a selector in xray, not a preference list: each leg gets exactly one
    value. `h3` (QUIC) and `h2` (TCP) ride `stream-one` full-duplex; the `http/1.1`
    fallback uses `packet-up` because HTTP/1.1 cannot stream a single-request
    bidirectional body.

    A path of None drops all proxy legs (no WS fallback is emitted).
    """
    proxies: list[dict] = []
    legs = _XHTTP_LEGS if alpn_has_h3 else tuple(leg for leg in _XHTTP_LEGS if leg[0] != "h3")

    tag_counts = Counter(node_tag(node) for node in nodes)

    if xhttp_path:
        for alpn, mode, suffix in legs:
            for node in nodes:
                host, port = _split_node_host_port(node)
                base_tag = node_tag(node)
                effective_tag = f"{base_tag}-{port}" if tag_counts[base_tag] > 1 else base_tag
                proxies.append(
                    _vless_outbound(
                        f"{effective_tag}-{suffix}",
                        host,
                        port,
                        vless_id,
                        {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": _tls_settings(host, [alpn]),
                            "xhttpSettings": {
                                "path": xhttp_path,
                                "host": _format_xhttp_host(host),
                                "mode": mode,
                            },
                        },
                    )
                )

    # INVARIANT: direct/block stay last. A leastPing balancer falls back to
    # outbounds[0] until the first observatory probe lands, so a `direct` in
    # that slot would leak the first ~30s of traffic outside the tunnel.
    return proxies + [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ]


BALANCER_TAG = "cloud-balancer"
PING_DESTINATION = "https://www.gstatic.com/generate_204"

# Spelled out rather than `geoip:private`: in JSON mode Happ decides which
# fragments of the geo databases reach the core, and this must not depend on
# that. Covers unspecified, RFC 1918, CGNAT, loopback, link-local, multicast
# and broadcast, plus the IPv6 equivalents.
PRIVATE_CIDRS = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]


def _vless_path(server: ServerConfig, kind: str) -> str | None:
    """The first plain VLESS endpoint path of a kind, or None if the server has none.

    Xray cannot speak the carrier padding, so padded endpoints are skipped even
    when listed first.

    The subscription rides a single xhttp path; a server that offers several
    plain endpoints of a kind contributes its first, in config order.
    """
    endpoints = [e for e in endpoints_of_kind(server, kind) if not e.padded]
    return endpoints[0].path if endpoints else None


def build_config(user: User, nodes: Sequence[str], server: ServerConfig) -> dict:
    """One complete Xray config for a single user, over the server's xhttp_vless endpoint."""
    selector = [f"{node_tag(node)}-" for node in nodes]
    xhttp_path = _vless_path(server, "xhttp_vless")

    return {
        "remarks": f"{user.name} cloud-balancer",
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "settings": {"auth": "noauth", "udp": True},
                # Without sniffing the TUN hands the core a locally resolved
                # IP and the domain never reaches the server.
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": False,
                },
            },
            {
                "tag": "http-in",
                "protocol": "http",
                "listen": "127.0.0.1",
                "port": 10809,
            },
        ],
        "outbounds": build_outbounds(user.vless_id, xhttp_path, nodes, alpn_has_h3=server.alpn_has_h3),
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "ip": PRIVATE_CIDRS, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "balancerTag": BALANCER_TAG},
            ],
            "balancers": [
                {
                    "tag": BALANCER_TAG,
                    "selector": selector,
                    "strategy": {"type": "leastPing"},
                }
            ],
        },
        # Probes ride the outbound they measure, so they cover the whole path
        # entry -> exit -> internet, not just the entry node being up.
        "burstObservatory": {
            "subjectSelector": selector,
            "pingConfig": {
                "destination": PING_DESTINATION,
                "interval": "30s",
                "timeout": "5s",
                "sampling": 3,
            },
        },
    }


