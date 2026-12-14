# `access-keys` — Client Subscription & Key Generator

Python tooling for generating per-user client artifacts and subscription links from an `outline-server` TOML configuration.

[Русская версия](README.ru.md)

## Overview

`generate_keys.py` reads the server configuration (`[access_keys]`, `[[endpoint]]`, `[[users]]`, `[session_resumption]`, `[cluster]`) and writes per-user artifacts for every active (non-disabled) user:

- `<user>.toml` — full `outline-client` configuration (active-passive uplink chain across entry nodes, fallbacks, `shared_resume`, carrier padding, and OWF primary wire when enabled).
- `<user>.txt` — list of share links (`owf://`, `vless://`, `ss://`), one per line.
- `<user>.json` — Xray-JSON subscription (`network = "xhttp"`, TLS `serverName` omitted for IP literals, bracketed IPv6 `xhttpSettings.host`, port-disambiguated tags on host collisions).
- `<user>.conf` — legacy Shadowsocks (`ssconf://`) JSON configuration when plain SS endpoints exist.

## Usage

```bash
python3 access-keys/generate_keys.py --config /path/to/server.toml --out /path/to/out
# Print subscription URLs as JSON for one user:
python3 access-keys/generate_keys.py --config /path/to/server.toml --user alice --links-json
```

Environment variables:
- `OUTLINE_FLEET_NODES` — comma-separated list of entry node `host[:port]` entries (default: `cloud1.example.com,cloud2.example.com`).

## Tests

```bash
python3 -m unittest discover -s access-keys
```
