#!/usr/bin/env python3
"""URI construction for access-key artifacts.

Byte-for-byte equivalent to `config/access_key.rs`. No file I/O lives here so
the whole layer can be checked against the golden corpus.
"""

from __future__ import annotations

import base64
import ipaddress

_QUERY_SAFE = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_FRAGMENT_SAFE = _QUERY_SAFE | {":"}


def _percent_encode(value: str, safe: frozenset[str] | set[str]) -> str:
    out: list[str] = []
    for byte in value.encode("utf-8"):
        ch = chr(byte)
        if ch in safe:
            out.append(ch)
        else:
            out.append(f"%{byte:02X}")  # uppercase hex, as in Rust
    return "".join(out)


def percent_encode_query_value(value: str) -> str:
    return _percent_encode(value, _QUERY_SAFE)


def percent_encode_fragment(value: str) -> str:
    return _percent_encode(value, _FRAGMENT_SAFE)


def normalize_path(path: str) -> str:
    return path if path.startswith("/") else f"/{path}"


def normalize_host(host: str) -> str:
    """Bracket a bare IPv6 literal; leave anything else alone."""
    if host.startswith("[") or ":" not in host:
        return host
    addr, _, port = host.rpartition(":")
    if port.isdigit():
        try:
            ipaddress.IPv6Address(addr)
        except ValueError:
            pass
        else:
            return f"[{addr}]:{port}"
    return f"[{host}]"


def _strip_host_port(host: str) -> str:
    if host.startswith("["):
        closing = host.find("]")
        return host[1:closing] if closing != -1 else host[1:]
    head, sep, tail = host.rpartition(":")
    return head if sep and tail.isdigit() else host


def authority_with_default_port(host: str, default_port: int) -> str:
    normalized = normalize_host(host)
    if normalized.startswith("["):
        return normalized if "]:" in normalized else f"{normalized}:{default_port}"
    head, sep, tail = normalized.rpartition(":")
    if sep and tail.isdigit():
        return normalized
    return f"{normalized}:{default_port}"


def host_short_label(host: str) -> str:
    raw = _strip_host_port(host)
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        head, sep, _ = raw.partition(".")
        return head if sep else raw
    return raw


def carrier_label(host: str, user_id: str, transport: str) -> str:
    return f"{host_short_label(host)}:{user_id}-{transport}"


def join_url(base: str, suffix: str) -> str:
    if not (base.startswith("https://") or base.startswith("http://")):
        raise ValueError("url_base must start with http:// or https://")
    return f"{base.rstrip('/')}/{suffix}"


def ssconf_url(config_url: str) -> str:
    for scheme in ("https://", "http://"):
        if config_url.startswith(scheme):
            return f"ssconf://{config_url[len(scheme):]}"
    if config_url.startswith("ssconf://"):
        return config_url
    raise ValueError("config URL must start with http://, https:// or ssconf://")


def ss_userinfo(method: str, password: str) -> str:
    """SIP002 userinfo: url-safe base64 of `method:password`, no padding."""
    raw = f"{method}:{password}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def alpn_list(scheme: str, has_h3: bool, carrier: str) -> str | None:
    """Comma-separated ALPN preference list, or None for plain HTTP.

    `http/1.1` is the universal floor for WS and XHTTP packet-up. stream-one
    omits it: h1 cannot full-duplex, so the server answers 505 and a client
    that picked h1 bounces on every dial.
    """
    if scheme != "wss":
        return None
    entries = ["h3"] if has_h3 else []
    entries.append("h2")
    if carrier in ("ws", "packet-up"):
        entries.append("http/1.1")
    return ",".join(entries)


def _security(scheme: str) -> str:
    return "tls" if scheme == "wss" else "none"


def _default_port(scheme: str) -> int:
    return 443 if scheme == "wss" else 80


def _alpn_segment(alpn: str | None) -> str:
    return f"&alpn={percent_encode_query_value(alpn)}" if alpn else ""


def vless_ws_uri(
    vless_id: str, host: str, scheme: str, path: str, label: str, alpn: str | None
) -> str:
    fragment = carrier_label(host, label, "vless-ws")
    return (
        f"vless://{vless_id}@{authority_with_default_port(host, _default_port(scheme))}"
        f"?type=ws&security={_security(scheme)}{_alpn_segment(alpn)}"
        f"&path={percent_encode_query_value(normalize_path(path))}"
        f"&encryption=none#{percent_encode_fragment(fragment)}"
    )


def vless_xhttp_uri(
    vless_id: str,
    host: str,
    scheme: str,
    path: str,
    label: str,
    mode: str,
    alpn: str | None,
) -> str:
    fragment = carrier_label(host, label, f"vless-xhttp-{mode}")
    return (
        f"vless://{vless_id}@{authority_with_default_port(host, _default_port(scheme))}"
        f"?type=xhttp&mode={mode}&security={_security(scheme)}{_alpn_segment(alpn)}"
        f"&path={percent_encode_query_value(normalize_path(path))}"
        f"&encryption=none#{percent_encode_fragment(fragment)}"
    )


def ss_ws_uri(
    method: str,
    password: str,
    host: str,
    scheme: str,
    path: str,
    label: str,
    alpn: str | None,
) -> str:
    fragment = carrier_label(host, label, "ss-ws")
    return (
        f"ss://{ss_userinfo(method, password)}"
        f"@{authority_with_default_port(host, _default_port(scheme))}"
        f"?type=ws&security={_security(scheme)}{_alpn_segment(alpn)}"
        f"&path={percent_encode_query_value(normalize_path(path))}"
        f"#{percent_encode_fragment(fragment)}"
    )


def ss_xhttp_uri(
    method: str,
    password: str,
    host: str,
    scheme: str,
    path: str,
    label: str,
    mode: str,
    alpn: str | None,
) -> str:
    fragment = carrier_label(host, label, f"ss-xhttp-{mode}")
    return (
        f"ss://{ss_userinfo(method, password)}"
        f"@{authority_with_default_port(host, _default_port(scheme))}"
        f"?type=xhttp&mode={mode}&security={_security(scheme)}{_alpn_segment(alpn)}"
        f"&path={percent_encode_query_value(normalize_path(path))}"
        f"#{percent_encode_fragment(fragment)}"
    )


def host_is_loopback(host: str) -> bool:
    """True for loopback hosts (`127.0.0.0/8`, `::1`, `localhost`, optional port)."""
    _, bare = _owf_authority_and_host(host, 80)
    if bare.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(bare).is_loopback
    except ValueError:
        return False


def _owf_authority_and_host(host: str, default_port: int) -> tuple[str, str]:
    """Resolve `(authority, bare_host)` for OWF URIs, keeping explicit `host:port`."""
    if host.startswith("["):
        closing = host.find("]")
        bare = host[1:closing] if closing != -1 else host[1:]
        rest = host[closing + 1 :] if closing != -1 else ""
        if rest.startswith(":") and rest[1:].isdigit():
            return host, bare
        return f"[{bare}]:{default_port}", bare

    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            addr, _, port = host.rpartition(":")
            if port.isdigit():
                try:
                    ipaddress.IPv6Address(addr)
                except ValueError:
                    return f"{addr}:{port}", addr
                return f"[{addr}]:{port}", addr
        else:
            return f"[{host}]:{default_port}", host

    normalized = normalize_host(host)
    return authority_with_default_port(host, default_port), _strip_host_port(normalized)


def owf_uri(
    owf_secret: str,
    host: str,
    scheme: str,
    path: str,
    label: str,
    has_h3: bool,
    cookie_name: str = "sid",
    fp: str | None = None,
) -> str:
    """Canonical OWF share-link URI (`owf://...`).

    Omits `fp=` by default so each client chooses a browser fingerprint profile
    via its OS-aware strategy (`process_stable` / `fingerprint_profile_pin`).
    """
    authority, bare_host = _owf_authority_and_host(host, _default_port(scheme))
    fragment = carrier_label(authority, label, "owf")
    try:
        ipaddress.ip_address(bare_host)
        is_ip = True
    except ValueError:
        is_ip = False

    params: list[str] = []
    if scheme == "wss":
        if not is_ip:
            params.append(f"sni={percent_encode_query_value(bare_host)}")
        if fp:
            params.append(f"fp={percent_encode_query_value(fp)}")
        if not has_h3:
            params.append("alpn=h2")
    else:
        if not host_is_loopback(host):
            raise ValueError(
                "owf:// security=none is allowed only for loopback hosts; "
                "OWF frames carry no transport encryption, use wss (TLS) for public hosts"
            )
        params.append("security=none")
        if fp:
            params.append(f"fp={percent_encode_query_value(fp)}")

    if cookie_name != "sid":
        params.append(f"cookie={percent_encode_query_value(cookie_name)}")

    query = f"?{'&'.join(params)}" if params else ""
    return (
        f"owf://{owf_secret}@{authority}{normalize_path(path)}"
        f"{query}#{percent_encode_fragment(fragment)}"
    )
