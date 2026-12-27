#!/usr/bin/env python3
"""Parse an outline-server config.toml into what the access-key artifacts need.

The model mirrors the Rust side: users are pure credentials, carriers come from
the global `[[endpoint]]` list (`{path, kind, padded}`), and the ALPN decision
follows `Config::h3_enabled` + `effective_h3_listen`. Getting one of them wrong
produces artifacts that look right and dial a path the server does not serve.
"""

from __future__ import annotations

import base64
import binascii
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import uri

DEFAULT_METHOD = "chacha20-ietf-poly1305"
DEFAULT_SCHEME = "wss"
ENDPOINT_KINDS = frozenset(
    ("xhttp_ss", "xhttp_ss_tcp", "xhttp_ss_udp", "xhttp_vless", "owf")
)
DEFAULT_OWF_COOKIE_NAME = "sid"
RESERVED_ROOT_AUTH_COOKIE_NAME = "auth_attempts"
_OWF_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_COOKIE_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

# nginx serves the artifacts from here on every node in the fleet
# (`root /var/www/html` in sites-available/default), which is what makes a
# URL path derivable from `write_dir` at all.
NGINX_DOCUMENT_ROOT = "/var/www/html"


@dataclass(frozen=True)
class AccessKeys:
    """The `[access_keys]` fields the artifacts are built from.

    `write_dir` is where the artifacts land. It is the same key the binary's
    `--write-access-keys-dir` mode reads, so the node's config.toml is the one
    place naming that directory. It stays out of this repository on purpose:
    the served directory is unguessable-by-design and its name is the only
    thing standing between the internet and every user's credentials.

    `print` is deliberately absent: it gated an extra stdout report in the
    binary, the generator has no such report, and carrying a field nothing
    reads only invites someone to believe it does something.
    """

    public_host: str
    public_scheme: str
    url_base: str | None
    write_dir: str | None
    nodes: tuple[str, ...] | None = None


@dataclass(frozen=True)
class User:
    """A pure credential. Users no longer carry paths of their own.

    A user with a `password` works on every SS endpoint of the server; a user
    with a `vless_id` works on every VLESS endpoint. Which endpoints exist is a
    server-wide decision — the `[[endpoint]]` list — not a per-user one.
    """

    name: str
    filename: str
    password: str | None
    method: str
    vless_id: str | None
    owf_secret: str | None = None


@dataclass(frozen=True)
class Endpoint:
    """One `[[endpoint]]` on the server: a carrier path, its kind, and padding.

    Mirrors the server's `EndpointConfig`. `kind` is the snake_case tag the TOML
    carries — `xhttp_ss`, `xhttp_ss_tcp`, `xhttp_ss_udp`, `xhttp_vless`, `owf`.
    The combined SS kind (`xhttp_ss`) carries both legs on one path; `*_tcp` / `*_udp`
    kinds are the split legs.

    `padded` is per-endpoint now, replacing the old global `[padding] paths`
    list. Padding is config-synchronised, not negotiated on the wire: a client
    dialing a padded endpoint must enable padding to match, and one dialing a
    plain endpoint must not, or the frames feed the wrong decoder and the
    session dies.
    """

    path: str
    kind: str
    padded: bool
    cookie_name: str = DEFAULT_OWF_COOKIE_NAME


@dataclass(frozen=True)
class SessionResumption:
    """The server's `[session_resumption]` block.

    `enabled` mints the Session IDs a client's carrier migration re-attaches
    to; without it the client-side knob is inert. `downlink_buffer_bytes` is
    the v2 Symmetric Downlink Replay ring — at 0 only the uplink gap is
    replayed and a migrated download keeps a hole where the downstream bytes
    were.
    """

    enabled: bool
    downlink_buffer_bytes: int


@dataclass(frozen=True)
class ServerConfig:
    access_keys: AccessKeys
    users: tuple[User, ...]
    alpn_has_h3: bool
    endpoints: tuple[Endpoint, ...] = ()
    session_resumption: SessionResumption = SessionResumption(
        enabled=False, downlink_buffer_bytes=0
    )
    cluster_enabled: bool = False
    disabled_users: frozenset[str] = frozenset()


def endpoints_of_kind(server: ServerConfig, *kinds: str) -> list[Endpoint]:
    """The server's endpoints of the given kind(s), in config order.

    Order is preserved so the first matching endpoint is well-defined and the wire
    chain / share-link order stays stable across regenerations.
    """
    wanted = frozenset(kinds)
    return [endpoint for endpoint in server.endpoints if endpoint.kind in wanted]


def user_has_owf(user: User, server: ServerConfig) -> bool:
    """Whether OWF is active for this user (both `owf_secret` and `owf` endpoint exist)."""
    return user.owf_secret is not None and bool(endpoints_of_kind(server, "owf"))


def sanitize_filename(value: str) -> str:
    """Mirrors `sanitize_filename` in access_key.rs."""
    out = "".join(
        ch if (ch.isascii() and (ch.isalnum() or ch in "._-")) else "_" for ch in value
    )
    return out or "user"


def _h3_in_alpn(server: dict) -> bool:
    """True when the URI should advertise h3.

    Rust: `effective_h3_listen().is_some()`, i.e. h3 is enabled AND has a listen
    address. Enabled means a default cert pair (h3's own, else the TCP one) or a
    non-empty cert array — where the h3 array inherits the TCP array only when
    the key is absent entirely; an explicit `certs = []` opts out.
    """
    h3 = server.get("h3", {})
    if h3.get("listen") is None:
        return False

    tcp_cert = server.get("cert_path") or server.get("tls_cert_path")
    tcp_key = server.get("key_path") or server.get("tls_key_path")
    cert_path = h3.get("cert_path") or tcp_cert
    key_path = h3.get("key_path") or tcp_key
    if cert_path and key_path:
        return True

    certs = h3["certs"] if "certs" in h3 else server.get("certs", [])
    return bool(certs)


def _derive_url_base(public_host: str, public_scheme: str, write_dir: str | None) -> str | None:
    """Where clients fetch the artifacts from, when the config does not say.

    The URL path is `write_dir` taken relative to the nginx document root, so
    a nested directory keeps its whole path: `/var/www/html/keys/prod` becomes
    `/keys/prod`, not `/prod`. The scheme follows the transport one — `wss` is
    served over https, `ws` over http.

    A `write_dir` outside the document root derives nothing. The URL path
    simply is not knowable from a filesystem path in that case, and inventing
    one would fail the worst way available here: artifacts written correctly,
    with links inside them pointing at a directory that does not exist. Such a
    deployment must spell `url_base` out.
    """
    if not write_dir:
        return None
    try:
        relative = PurePosixPath(write_dir.rstrip("/")).relative_to(NGINX_DOCUMENT_ROOT)
    except ValueError:
        return None
    if not relative.parts:
        return None
    scheme = "https" if public_scheme == "wss" else "http"
    return f"{scheme}://{public_host}/{relative}"


def _validate_owf_secret(raw: object, config_path: str | Path, user_name: str) -> str:
    """Validate a 32-byte unpadded base64url OWF secret matching Rust OwfSecret::from_base64url."""
    if not isinstance(raw, str):
        raise SystemExit(
            f"{config_path}: user {user_name!r} owf_secret must be a string"
        )
    trimmed = raw.strip()
    if not _OWF_SECRET_RE.fullmatch(trimmed):
        raise SystemExit(
            f"{config_path}: user {user_name!r} has invalid owf_secret "
            "(expected 43-char unpadded base64url)"
        )
    try:
        decoded = base64.urlsafe_b64decode(trimmed + "=")
    except (ValueError, binascii.Error) as exc:
        raise SystemExit(
            f"{config_path}: user {user_name!r} has invalid owf_secret: {exc}"
        ) from exc
    if (
        len(decoded) != 32
        or base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != trimmed
    ):
        raise SystemExit(
            f"{config_path}: user {user_name!r} has invalid owf_secret "
            "(must decode to exactly 32 canonical bytes)"
        )
    return trimmed


def load(path: str | Path) -> ServerConfig:
    with open(path, "rb") as handle:
        raw = tomllib.load(handle)

    server = raw.get("server", {})
    ak_section = raw.get("access_keys", {})

    public_host = ak_section.get("public_host")
    if not public_host:
        raise SystemExit(f"{path}: [access_keys] public_host is required")

    public_scheme = ak_section.get("public_scheme") or DEFAULT_SCHEME
    if public_scheme not in ("ws", "wss"):
        raise SystemExit(f'{path}: public_scheme must be either "ws" or "wss"')
    if "file_extension" in ak_section:
        raise SystemExit(f"{path}: [access_keys] file_extension is no longer supported")

    raw_nodes = ak_section.get("nodes")
    parsed_nodes: tuple[str, ...] | None = None
    if raw_nodes is not None:
        if not isinstance(raw_nodes, list):
            raise SystemExit(f"{path}: [access_keys] nodes must be a list of strings")
        cleaned_nodes: list[str] = []
        for entry in raw_nodes:
            if not isinstance(entry, str) or not entry.strip():
                raise SystemExit(
                    f"{path}: [access_keys] nodes entries must be non-empty strings"
                )
            cleaned_nodes.append(entry.strip())
        if cleaned_nodes:
            parsed_nodes = tuple(cleaned_nodes)

    write_dir = ak_section.get("write_dir")
    access_keys = AccessKeys(
        public_host=public_host,
        public_scheme=public_scheme,
        url_base=ak_section.get("url_base") or _derive_url_base(public_host, public_scheme, write_dir),
        write_dir=write_dir,
        nodes=parsed_nodes,
    )

    default_method = raw.get("shadowsocks", {}).get("method") or DEFAULT_METHOD

    users: list[User] = []
    disabled_users: set[str] = set()
    seen: set[str] = set()
    for entry in raw.get("users", []):
        name = entry.get("id")
        if not name:
            continue
        if name in seen:
            raise SystemExit(f"{path}: duplicate user id {name!r}")
        seen.add(name)
        if not entry.get("enabled", True):
            disabled_users.add(name)
            continue
        raw_owf_secret = entry.get("owf_secret")
        if (
            entry.get("password") is None
            and entry.get("vless_id") is None
            and raw_owf_secret is None
        ):
            continue
        owf_secret = (
            _validate_owf_secret(raw_owf_secret, path, name)
            if raw_owf_secret is not None
            else None
        )

        users.append(
            User(
                name=name,
                filename=sanitize_filename(name),
                password=entry.get("password"),
                method=entry.get("method") or default_method,
                vless_id=entry.get("vless_id"),
                owf_secret=owf_secret,
            )
        )

    # TOML `[[endpoint]]` tables land under the `endpoint` key. Padding is a
    # per-endpoint flag now, so there is no `[padding] paths` list to read.
    endpoints: list[Endpoint] = []
    for entry in raw.get("endpoint", []):
        ep_path = entry.get("path")
        kind = entry.get("kind")
        if kind is not None and kind not in ENDPOINT_KINDS:
            raise SystemExit(f"{path}: unsupported [[endpoint]] kind {kind!r}")
        if not ep_path or not kind:
            continue
        if kind == "owf":
            if (
                "?" in ep_path
                or "#" in ep_path
                or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in ep_path)
                or "{" in ep_path
                or "}" in ep_path
            ):
                raise SystemExit(
                    f'{path}: [[endpoint]] {ep_path!r} with kind = "owf" '
                    "contains invalid characters (?, #, whitespace/control, or braces)"
                )
            for seg in ep_path.split("/"):
                low = seg.lower()
                if seg in (".", "..") or low in ("%2e", "%2e%2e", ".%2e", "%2e.") or "%2f" in low or "%5c" in low:
                    raise SystemExit(
                        f'{path}: [[endpoint]] {ep_path!r} with kind = "owf" '
                        f"must not contain dot-segments or encoded path separators ({seg!r})"
                    )
            if "padded" in entry and not bool(entry["padded"]):
                raise SystemExit(
                    f'{path}: [[endpoint]] {ep_path!r} with kind = "owf" '
                    "cannot have padded = false"
                )
            padded = True
            raw_cookie = entry.get("cookie_name")
            if raw_cookie is None:
                cookie_name = DEFAULT_OWF_COOKIE_NAME
            else:
                if not isinstance(raw_cookie, str) or not _COOKIE_TOKEN_RE.match(raw_cookie):
                    raise SystemExit(
                        f'{path}: [[endpoint]] {ep_path!r} has invalid OWF cookie_name {raw_cookie!r}: '
                        "must be a non-empty RFC 6265 token"
                    )
                if raw_cookie == RESERVED_ROOT_AUTH_COOKIE_NAME:
                    raise SystemExit(
                        f'{path}: [[endpoint]] {ep_path!r} OWF cookie_name must not equal '
                        f"reserved root auth cookie {RESERVED_ROOT_AUTH_COOKIE_NAME!r}"
                    )
                cookie_name = raw_cookie
        else:
            padded = bool(entry.get("padded", False))
            cookie_name = DEFAULT_OWF_COOKIE_NAME
        endpoints.append(
            Endpoint(path=ep_path, kind=kind, padded=padded, cookie_name=cookie_name)
        )

    resumption_section = raw.get("session_resumption", {})

    result = ServerConfig(
        access_keys=access_keys,
        users=tuple(users),
        alpn_has_h3=_h3_in_alpn(server),
        endpoints=tuple(endpoints),
        session_resumption=SessionResumption(
            enabled=bool(resumption_section.get("enabled", False)),
            downlink_buffer_bytes=int(resumption_section.get("downlink_buffer_bytes", 0)),
        ),
        # Absent or false means standalone: the mesh listener never starts and
        # session ids stay plain random, so a group cannot share resumption.
        cluster_enabled=bool(raw.get("cluster", {}).get("enabled", False)),
        disabled_users=frozenset(disabled_users),
    )
    if (
        public_scheme != "wss"
        and not uri.host_is_loopback(public_host)
        and any(user_has_owf(user, result) for user in result.users)
    ):
        raise SystemExit(
            f'{path}: [access_keys] public_scheme = "ws" with OWF enabled requires a loopback '
            "public_host: OWF frames carry no transport encryption; use public_scheme = \"wss\" (TLS)"
        )
    return result


def validate_owf_plaintext_hosts(server: ServerConfig, hosts: Sequence[str]) -> None:
    """Reject plaintext OWF node hosts when `public_scheme = "ws"` is active for OWF."""
    if server.access_keys.public_scheme == "wss":
        return
    if not any(user_has_owf(user, server) for user in server.users):
        return
    for host in hosts:
        if not uri.host_is_loopback(host):
            raise SystemExit(
                f'access_keys nodes: plaintext OWF (public_scheme = "ws") is allowed only for '
                f"loopback hosts, got {host!r}; use public_scheme = \"wss\" (TLS) or a loopback node"
            )
