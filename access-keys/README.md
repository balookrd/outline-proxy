# Access-key artifact generation

[Русский](README.ru.md)

For operators and developers of `outline-server`. The Python 3.11+ generator
(`generate_keys.py`, standard library only) reads a node's `config.toml` and
writes up to three files per enabled user. Run local commands from the repository
root. Node-side examples assume the generator is installed under
`/opt/outline/access-keys`; publishing or deployment requires owner approval.

Names such as `fleet.example`, `relay-a`…`relay-d`, `exit-a`…`exit-e`,
`home-a` and `home-b` are illustrative fleet names. `<user>` is a configured
user ID, `<node>` a node FQDN, `<keys-dir>` the secret URL directory component,
and `<write-dir>` the full filesystem `[access_keys] write_dir`.

| File | Condition | Contents |
|---|---|---|
| `<user>.json` | VLESS ID and a non-padded `xhttp_vless` endpoint | Xray subscription with a node balancer |
| `<user>.toml` | At least one eligible wire | `outline-client` App Config, including Android TUN settings |
| `<user>.txt` | At least one URI | OWF, SS and VLESS links, one per line |

`owf://` links lead when the user has an `owf_secret` and the node has an OWF
endpoint; SS and VLESS links follow in artifact order. The generator no longer
creates Outline App `.conf`/`.yaml`, `ssconf://`, `outline_url` or `written_conf`.
The historic `ws_url` field and `ws_toml.py` name refer to App Config, not WS.

## Origin and golden corpus

Generation previously lived in the server binary, with up to seven files per
user. Moving it to Python initially preserved URIs byte-for-byte and changed
the file layout. Binary-side generation was subsequently removed. The
[golden corpus](golden/README.md) now anchors the Python generator itself:
the synthetic config produces 13 artifacts, compared byte-for-byte by tests.
Format changes require a corresponding reviewed golden diff.

## Run the generator

On an approved node, as root:

```bash
sudo /opt/outline/access-keys/generate_keys.py
```

| Argument | Default or effect |
|---|---|
| `--config` | `/etc/outline-server/config.toml` |
| `--out-dir` | `[access_keys] write_dir`; no built-in directory |
| `--node` | Repeat per node; otherwise `[access_keys].nodes`, then `DEFAULT_NODES` in `xray_json.py` |
| `--dry-run` | Render without writing |
| `--prune` | Remove stale top-level `.conf`, `.yaml`, `.json`, `.toml`, `.txt` files |
| `--json-report` | JSON stdout: `nodes`, `users`, `pruned`, `group_warnings` |
| `--user <id> --links-json` | One user's URLs, share links, artifacts and warnings; no writes |

`--links-json` returns `2` for a disabled user and `3` for an unknown user.
Without `--prune` or `--links-json`, no enabled users is an error. With
`--prune`, an empty user set removes all stale managed artifacts. Pruning skips
dotfiles, symlinks, subdirectories and unrelated extensions.

`--file-extension` and `[access_keys] file_extension` are rejected. Before
deploying this version, migrate Outline App users, remove that flag from the
external `save-keys.sh` wrapper and remove the configuration field. Back up
served artifacts before an owner-approved `--prune`: it removes old `.conf`
and `.yaml` even for active users, and this generator cannot recreate them.

## Configure `[access_keys]`

```toml
[access_keys]
public_host = "cloud.fleet.example"
write_dir = "/var/www/html/<keys-dir>/"
nodes = ["relay-a.fleet.example", "relay-b.fleet.example"]
```

Replace `<keys-dir>` with the private directory component on the node; do not
commit that value.

| Key | Default | Meaning |
|---|---|---|
| `public_host` | Required | Host used in generated links |
| `write_dir` | None | Output directory; also used to derive `url_base` |
| `public_scheme` | `wss` | Historic TLS selector: `wss` → HTTPS/TLS, `ws` → HTTP/plaintext |
| `url_base` | Derived when possible | Explicit artifact base URL takes precedence |
| `nodes` | CLI, then config, then built-in nodes | Hosts for JSON balancing and TOML uplinks |
| `print` | Ignored | Not part of generator reporting |

`url_base` uses the full path of `write_dir` relative to `/var/www/html`
(`NGINX_DOCUMENT_ROOT`): `/var/www/html/keys/prod` maps to `/keys/prod`, not
`/prod`. Outside that root, no URL is guessed; set an explicit base when
publishing from another location or host.

The illustrative `home-a`/`home-b` nodes keep artifacts outside the web root,
under `/opt/outline/access-keys-out/`, with nginx disabled. No base URL is
derived there; direct proxy URIs remain usable without subscription hosting.

## Protect the serving directory

The nginx directory is not authenticated. Anyone who knows its path can
enumerate credential-bearing artifacts. Keep its name only in node configuration,
not source, logs or examples. The subscription nginx block uses
`__KEYS_PREFIX__` in [nginx-subscription-headers.conf](nginx-subscription-headers.conf).
The external infrastructure repository also uses configuration-derived prefixes.

Missing both `write_dir` and `--out-dir` fails with `no output directory`.
Writes use `.<name>.tmp` plus `os.replace`. Files, including temporary files,
are created at `0640`; new directories use `0750`, existing directory modes
are unchanged. The generator explicitly sets group `www-data`. If it cannot,
it reports a warning: nginx may answer `403` for root-owned `0640` files.
The nginx block denies dotfiles, including leftover temporary files.

To inspect tags without printing credentials, on the node as root:

```bash
sudo jq -r '.[0].outbounds[].tag' <write-dir>/<user>.json
```

Do not `cat` artifacts into shared logs: they contain credentials.

## Resolve users and endpoints

Users contain `id`, `password`, `vless_id`, `owf_secret`, `method`, not paths.
Accepted endpoint kinds are `xhttp_ss`, `xhttp_ss_tcp`, `xhttp_ss_udp`,
`xhttp_vless`, `owf`. Old `ws_ss`, `ws_ss_tcp`, `ws_ss_udp`, `ws_vless` and
unknown kinds fail validation. Split XHTTP SS kinds are accepted by the model
but do not join the generated combined-path chain.

Per-user `method` wins over `[shadowsocks].method`, then
`chacha20-ietf-poly1305`. Disabled users and users without credentials are
omitted. Duplicate IDs fail. Filenames replace characters other than ASCII
letters, digits and `._-` with `_`.

`owf_secret` is 43-character unpadded base64url encoding 32 bytes. OWF plaintext
(`public_scheme = "ws"`) is permitted only for loopback `public_host` and
node targets (`127.0.0.1`, `::1`, `localhost`); use `wss` otherwise.

## ALPN and Xray outbounds

| Carrier | H3 enabled | Otherwise |
|---|---|---|
| XHTTP `packet-up` | `h3,h2,http/1.1` | `h2,http/1.1` |
| XHTTP `stream-one` | `h3,h2` | `h2` |
| OWF | Omit `alpn`, default H3 | `alpn=h2` |

Plain HTTP carries no ALPN. H1 `stream-one` is omitted because the server
returns `505` rather than providing that duplex mode.
H3 detection follows the server's effective listener/certificate rules,
including inherited certificates; explicit `certs = []` disables inheritance.
OWF links use `sni=<host>` under TLS and omit `fp` so the client selects its
platform fingerprint strategy. `cookie` is emitted only for non-default names.

Xray uses the first non-padded `xhttp_vless` endpoint, never OWF. Per node it
gets H3/H2 `stream-one` and H1 `packet-up`, with proxy entries before `direct`
and `block`. `leastPing` uses the first outbound before initial measurements:
putting `direct` first would bypass the tunnel for approximately 30 seconds.
If the first proxy leg is dead, the initial connection can fail before probes
guide later requests. `burstObservatory` probes
`https://www.gstatic.com/generate_204` every 30 seconds, with a 5-second timeout.

## Generate App Config

One uplink per selected node contains share links and an ordered fallback chain:
OWF → VLESS XHTTP `stream-one` → SS XHTTP `stream-one` → VLESS XHTTP `packet-up`.
Missing credentials/endpoints remove their wire. HTTP-version descent stays
inside each wire (`xhttp_h3 → xhttp_h2 → xhttp_h1`), not separate uplinks.

Defaults in `ws_toml.py`:

| Setting | Value |
|---|---|
| `[tun] path`, `mtu` | `"vpn"`, `1280`; matches Android `ServerProfile.TUN_MTU` |
| `[tun.tcp] sniffing`, `carrier_migration` | `true` |
| Group mode/scope | `active_passive`, `global` |
| `shared_resume` | Enabled when server clustering is enabled |
| `reselect_interval` | `"6h"`; `auto_failback` is not emitted |
| `tun_wire_dial`, `health_weighted_selection` | `true` |
| Non-OWF `shuffle_wires` | `true`; stable per-user/node timer between `30m` and `60m` |
| OWF-led chain | No shuffling/timer, preserving OWF as primary |

The app applies mobile power settings itself (`MobilePowerConfig.kt`).
For non-OWF wires, any padded endpoint selects padded wires only and enables
client padding. Otherwise all plain non-OWF wires remain with padding off.
OWF always remains, with built-in padding; an OWF-only chain has client
`[padding] enabled = false`. Warnings identify excluded plain paths.

### Probes and migration warnings

| Probe setting | Value |
|---|---|
| Interval / timeout | `300` / `10` seconds |
| Minimum failures / attempts | `2` / `1` |
| Endpoint check / timeout | `true` / `2000` ms |
| DNS | `1.1.1.1:53`, `google.com` |
| TLS targets | `www.instagram.com`, `www.youtube.com`, `www.googletagmanager.com`, `www.googlevideo.com`, `api.telegram.org` |

The mobile interval is longer than fleet-side probing to limit battery and
bandwidth use; recovery without user traffic waits for the next probe cycle.
Without background probes, previously failed uplinks cannot report recovery
when no user traffic traverses them.

Warnings identify disabled session resumption, disabled clustering and missing
downstream replay buffering. Resumption is required for carrier migration;
clustering enables shared resume across nodes. The replay warning recommends
`65536` bytes, matching the client ring.

## Test and update the corpus

```bash
python3 -B -m unittest discover -s access-keys -p "test_*.py"
```

Tests use the standard library, no network and temporary output directories.
`GoldenCorpusTest` checks the whole artifact set; URI, artifact, JSON and TOML
tests cover individual formats. `golden/expected-ws` holds copies of generated
TOML also loaded by the Rust `generated_android_config_fixture_loads` test.
See [golden regeneration](golden/README.md#regenerate).

## Roll out and inspect subscriptions

Deploy only with owner approval, through the external infrastructure repository,
one node at a time. Generator installation does not itself require a service
restart. The node wrapper `/opt/outline/outline-server/save-keys.sh` invokes
the Python generator instead of the removed binary generation mode.
Remove `--file-extension` before switching versions, then run `--dry-run`
against the node configuration before writing or pruning.

Historical rollout notes for 2026-08-11: relay-a/relay-b used their pair as
entry nodes; exit-a…exit-e used themselves; home-a/home-b used
`ss.fleet.example` without publishing artifacts. Exit-e was later retired;
exit-c/exit-d became unreachable from Russia. Each home node had one service
user `cloud`, with public forwards `5443` (home-b) and `6443` (home-a), while
generated links used `443`. Hosts lacking rsync used tar over SSH; home-a's
sshguard required connection reuse to avoid bans.

That rollout found mismatched output and subscription directories on exit-b
and exit-e, months-old artifacts on exit-a/exit-c/exit-d, all 62 stale artifacts
on exit-e, and old per-carrier/user files. Operators aligned directories and
archived old files under `/var/backups/` before cleanup. These are historical
observations, not the current fleet inventory.

Nginx adds `profile-title` and `profile-update-interval: 12` to `.json`, `.toml`
and `.txt` via [the subscription block](nginx-subscription-headers.conf).
The documented installation had this block on relay-a/relay-b, not exit-a/exit-b.
Check the intended node with `--resolve`, rather than round-robin DNS:

```bash
curl -sS -D- -o /dev/null --resolve cloud.fleet.example:443:127.0.0.1 \
  https://cloud.fleet.example/<keys-dir>/<user>.toml | grep -i profile-
```

Infrastructure scripts derive the directory from `write_dir`, with historical
fallbacks to the wrapper's `--out-dir` or old `--write-access-keys-dir`.

## Known blind spot

Observatory probes follow the same outbound as traffic and detect node/path
failures, but cannot detect traffic escaping the tunnel while nodes remain
reachable. The historical 2026-08-11 loss of an `ip rule` on `ws0` after a
`systemd-networkd` change is an example of a failure that could still probe green.
