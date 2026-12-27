#!/usr/bin/env python3
"""Assemble per-user artifacts from the config model and the URI layer.

`legacy_artifacts` reproduces what the binary writes — one file per artifact.
Nothing writes those files any more; the function exists so equivalence can be
proven, both by the golden test and by the node-side comparison during rollout.
The shipped layout is three files per user, built from the same pieces.
"""

from __future__ import annotations

from dataclasses import dataclass

import uri
import ws_toml
from config_model import (
    ServerConfig,
    User,
    endpoints_of_kind,
    user_has_owf,
)


@dataclass(frozen=True)
class Artifact:
    name: str
    content: str


def has_subscription(user: User, server: ServerConfig) -> bool:
    """Whether this user gets a <user>.json — a VLESS id plus a plain xhttp_vless
    endpoint (Xray cannot speak the carrier padding)."""
    return bool(user.vless_id) and any(
        not e.padded for e in endpoints_of_kind(server, "xhttp_vless")
    )


def happ_url(user: User, server: ServerConfig) -> str | None:
    """The link handed to xray-family clients: the Xray-JSON subscription.

    The subscription has the fixed `.json` extension.
    """
    ak = server.access_keys
    if not ak.url_base or not has_subscription(user, server):
        return None
    return uri.join_url(ak.url_base, f"{user.filename}.json")


def ws_url(user: User, server: ServerConfig) -> str | None:
    """The link handed to the Android client: the outline-client config.

    The config has the fixed `.toml` extension.
    """
    ak = server.access_keys
    if not ak.url_base or not ws_toml.has_wires(user, server):
        return None
    return uri.join_url(ak.url_base, f"{user.filename}.toml")


def txt_url(user: User, server: ServerConfig) -> str | None:
    """The URL to <user>.txt (all share links, one per line)."""
    ak = server.access_keys
    if not ak.url_base or not user_urls(user, server):
        return None
    return uri.join_url(ak.url_base, f"{user.filename}.txt")


def legacy_artifacts(user: User, server: ServerConfig) -> list[Artifact]:
    """Every artifact the module emits for this user.

    Contains OWF and combined XHTTP (`xhttp_ss` / `xhttp_vless`) share links.
    """
    out: list[Artifact] = []
    ak = server.access_keys
    host, scheme, has_h3 = ak.public_host, ak.public_scheme, server.alpn_has_h3

    has_owf = user_has_owf(user, server)

    if has_owf:
        for endpoint in endpoints_of_kind(server, "owf"):
            out.append(
                Artifact(
                    f"{user.filename}-owf",
                    uri.owf_uri(
                        user.owf_secret,
                        host,
                        scheme,
                        endpoint.path,
                        user.name,
                        has_h3,
                        cookie_name=endpoint.cookie_name,
                    )
                    + "\n",
                )
            )

    if user.password is not None:
        for endpoint in endpoints_of_kind(server, "xhttp_ss"):
            for mode in ("packet-up", "stream-one"):
                out.append(
                    Artifact(
                        f"{user.filename}-ss-xhttp-{mode}",
                        uri.ss_xhttp_uri(
                            user.method,
                            user.password,
                            host,
                            scheme,
                            endpoint.path,
                            user.name,
                            mode,
                            uri.alpn_list(scheme, has_h3, mode),
                        )
                        + "\n",
                    )
                )

    if user.vless_id is not None:
        for endpoint in endpoints_of_kind(server, "xhttp_vless"):
            for mode in ("packet-up", "stream-one"):
                out.append(
                    Artifact(
                        f"{user.filename}-vless-xhttp-{mode}",
                        uri.vless_xhttp_uri(
                            user.vless_id,
                            host,
                            scheme,
                            endpoint.path,
                            user.name,
                            mode,
                            uri.alpn_list(scheme, has_h3, mode),
                        )
                        + "\n",
                    )
                )

    return out


def user_urls(user: User, server: ServerConfig) -> list[str]:
    """Lines of <user>.txt: OWF, SS and VLESS links in artifact order."""
    return [
        artifact.content.rstrip("\n")
        for artifact in legacy_artifacts(user, server)
        if artifact.content.startswith(("owf://", "ss://", "vless://"))
    ]
