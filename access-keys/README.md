# Access-key artifact generation

[Русский](README.ru.md)

For operators and developers of `outline-server`. The Python 3.11+ generator
(`generate_keys.py`, standard library only) reads a node's `config.toml` and
writes up to three files per user into the directory nginx serves. Run local
commands from the repository root. Node-side examples assume the generator is
installed under `/opt/outline/access-keys`; publishing or deployment requires
owner approval.

Names such as `fleet.example`, `relay-a`…`relay-d`, `exit-a`…`exit-e`,
`home-a` and `home-b` are illustrative fleet names. `<user>` is a configured
user ID, `<node>` a node FQDN, `<keys-dir>` the secret URL directory component,
and `<write-dir>` the full filesystem `[access_keys] write_dir`.

| File | Condition | Contents |
|---|---|---|
| `<user>.json` | VLESS ID and a non-padded VLESS endpoint | Xray subscription with a node balancer from `--node` |
| `<user>.toml` | At least one wire | `outline-client` App Config for the Android client |
| `<user>.txt` | At least one URI | All user URLs, one per line |

`<user>.txt` lists `owf://` first (when the user has an `owf_secret` and the
node has a `kind = "owf"` endpoint), then `ss://` and `vless://` in the order
the generator adds them. The generator no longer creates Outline App
`.conf`/`.yaml`, `ssconf://`, `outline_url` or `written_conf`. The historic
`ws_url` field and `ws_toml.py` name refer to App Config, not WebSocket.

## Origin and golden corpus

Generation previously lived in the server binary (`--write-access-keys-dir`),
with up to seven files per user — one per carrier. Changing the link format
required rebuilding the binary and deploying the whole fleet, and xray-client
compatibility was fixed several times in a row.

Moving to Python initially preserved URIs byte-for-byte and changed only the
file layout. Binary-side generation was subsequently removed, and the
[golden corpus](golden/README.md) (synthetic config plus 13 artifacts) was
snapshotted from the Python generator: it anchors the Python generator itself
rather than proving equivalence with Rust. Details and the re-snapshot command
are in [golden/README.md](golden/README.md).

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
| `--prune` | Remove stale top-level `.conf`, `.yaml`, `.json`, `.toml`, `.txt` files absent from the rendered users; dotfiles and symlinks are untouched |
| `--json-report` | JSON stdout instead of the text report: `nodes`, `users`, `pruned`, `group_warnings` |
| `--user <id> --links-json` | One user's URLs, share links, artifacts and warnings as JSON; no writes (exit `2` — disabled, `3` — unknown) |

Without `--prune` or `--links-json`, no enabled users is an error. With
`--prune`, an empty user set is a valid mode: all stale subscription files in
`out_dir` are removed. Pruning skips dotfiles, symlinks, subdirectories and
unrelated extensions.

`--file-extension` and `[access_keys] file_extension` are rejected. Before
deploying this version, remove `--file-extension` from the external
`save-keys.sh` wrapper and remove the configuration field from node configs.
First migrate Outline App users to a supported client, then run generation with
`--prune` after owner approval. It removes old `.conf`/`.yaml` even for active
users, and this generator cannot recreate them.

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
| `public_scheme` | `wss` | `wss` or `ws`; selects the derived URL scheme (`wss` → HTTPS/TLS, `ws` → HTTP/plaintext) and TLS/ALPN in links; with OWF active, `ws` is allowed only for loopback hosts |
| `url_base` | Derived when possible | Explicit artifact base URL always wins |
| `nodes` | None (`DEFAULT_NODES` without CLI `--node`) | Hosts for JSON balancing and TOML uplinks, used unless `--node` is passed |
| `print` | Ignored | The generator does not read it |

`url_base` is derived as `public_host` plus the full path of `write_dir` relative
to the nginx document root (`/var/www/html`, the `NGINX_DOCUMENT_ROOT` constant
in `config_model.py`). A nested directory keeps its full path:
`/var/www/html/keys/prod` maps to `/keys/prod`, not `/prod`.

A `write_dir` outside the nginx root yields no derived `url_base`: the URL path
for a filesystem path there is unknown, and a guessed path would produce
artifacts pointing at a nonexistent directory. Such a node must set an explicit
`url_base`; an explicit value is also needed when artifacts are served from a
different host than the one they are written to.

`file_extension` in `[access_keys]` and CLI `--file-extension` were removed:
passing them makes the generator fail. Outline App artifacts `.conf`/`.yaml`
and `ssconf://` links are no longer created. `--prune` still removes old
`.conf`/`.yaml`, including for active users.

### Node without subscription hosting

On `home-a` and `home-b` nginx is disabled: artifacts are needed on disk, but
there is nothing to publish them. There `write_dir` points outside the web root
— `/opt/outline/access-keys-out/`. Consequently:

- `url_base` is not derived, so the report has no `happ_url` or `ws_url`.
  `ss://` and `vless://` remain — they address the node's proxy port, not HTTP
  hosting;
- files containing passwords and `vless_id` are not in a directory that would
  become public if nginx were started on the node later.

"Served / not served" is expressed by the storage location, not a separate
flag, and the generator has no per-node conditions.

## Serving directory is a secret and lives in `config.toml`

The directory name is protected only by being unguessable: nginx serves it
without authentication, and `<user>.json` / `<user>.txt` / `<user>.toml` carry
the password and `vless_id`. Anyone who knows the path knows the credentials of
all users on the node by enumerating names.

Therefore the path is configured on the node via `[access_keys] write_dir` in
`config.toml` and never lands in the repository. The generator deliberately has
no built-in default: it would publish a secret in source. Without `write_dir`
and without `--out-dir` the generator fails with `no output directory` without
writing anything.

The same prefix is needed by the nginx subscription block, where it remains the
placeholder `__KEYS_PREFIX__` (see
[`nginx-subscription-headers.conf`](nginx-subscription-headers.conf)), like the
token in `ops/heartbeat/nginx-heartbeat.conf` (the `ambar` repository).

`--node` sets the balancer nodes in `.json` and the uplink nodes in `.toml`.
On cloud nodes this is the relay-a+relay-b pair (the default). On `exit-a` /
`exit-b` pass the node's own host: the subscription there must point to the
node that serves it, not to the cloud pair.

The report is printed to stdout — `save-keys.sh` redirects it to `users.txt`.
Per-user block:

```
user: <id>
written_json: <path>        # if there is a vless_id and a non-padded VLESS endpoint
written_toml: <path>        # if there is at least one wire
written_txt: <path>
happ_url: https://…/<user>.json        # link for Happ and other xray clients
ws_url: https://…/<user>.toml          # link for the Android client
warning: …                             # disabled server feature, see below
```

Lines that cannot exist for a user are absent: an SS-only user has no
`happ_url`. The generator prints the number of users and balancer nodes to
stderr.

`happ_url` always ends in `.json`, `ws_url` in `.toml`. The historical `ws_url`
name means App Config, not WebSocket. `outline_url`, `config_url` and
`written_conf` are not in the report.

Writes are atomic (temporary `.<name>.tmp` plus `os.replace`) — a client never
sees a half-written file. Artifacts are created with mode `0640` immediately
(`root:www-data`: the serving group reads, others do not), not `0644`; the
temporary file is opened with the same mode. New directories use `0750`;
existing directory modes are unchanged. A leftover `.tmp` file is not served by
nginx — dotfile serving is closed (`location ~ /\.` in
`nginx-subscription-headers.conf`).

Before the first run on the node, create `<keys-dir>` with
`sudo install -d -o root -g www-data -m 0750 <keys-dir>`. The nginx worker
needs search permission on this directory and each parent. Check with
`sudo -u www-data test -x <keys-dir>`. The generator changes the group of
artifact files. A directory created by root under a `root:root` parent can
still return HTTP 403 until its group or traversal permissions are corrected.

The `www-data` group is set explicitly. `0640` works only with the right group:
a file left as `root:root` is unreadable by the nginx worker, and every
subscription answers `403` from the moment it is regenerated — clients discover
it, not the generator run. Therefore `write_atomic` does `fchown` to group
`www-data`; if the group is missing or the run is not root, it prints
`WARNING: could not set group 'www-data' …` to stderr with a direct pointer to
the 403.

To inspect the result without printing credentials:

```bash
sudo jq -r '.[0].outbounds[].tag' <keys-dir>/<user>.json   # <keys-dir> = [access_keys] write_dir
```

`cat`-ing any artifact prints the password or `vless_id` — do not do it. Never
`cat` artifacts into shared logs: they contain credentials.

## Resolve users and endpoints

Users are pure credentials: `id`, `password`, `vless_id`, `owf_secret`,
`method`. They have no paths of their own — carriers are defined by the global
`[[endpoint]]` list with `{path, kind, padded, cookie_name}` entries, and a user
participates in every endpoint of their kind: users with `password` on SS
endpoints (`xhttp_ss`), with `vless_id` on XHTTP VLESS endpoints
(`xhttp_vless`), with `owf_secret` (43 characters, unpadded base64url of a
32-byte secret) on OWF endpoints (`kind = "owf"`). The loader accepts only
`xhttp_ss`, `xhttp_ss_tcp`, `xhttp_ss_udp`, `xhttp_vless` and `owf`. Old
`ws_ss`, `ws_ss_tcp`, `ws_ss_udp`, `ws_vless` and unknown kinds fail validation.
Split XHTTP SS kinds are accepted by the model but do not join the generated
combined-path chain.

Per-user `method` wins over `[shadowsocks].method`, then
`chacha20-ietf-poly1305`. The server resolves it the same way.

`enabled = false` excludes the user entirely; a user without `password`,
`vless_id` or `owf_secret` is skipped. A user without `vless_id` (or without a
non-padded VLESS endpoint on the server) gets no `.json`. Duplicate IDs fail.
The filename is `id` with every character other than ASCII letters, digits and
`._-` replaced with `_`.

`owf_secret` is 43-character unpadded base64url encoding 32 bytes. OWF plaintext
(`public_scheme = "ws"`) is permitted only for loopback `public_host` and node
targets (`127.0.0.1`, `::1`, `localhost`); use `wss` otherwise.

## ALPN in links

The `alpn` parameter in share links (`<user>.txt` and `link` in `<user>.toml`)
depends on the carrier and on whether h3 is enabled on the server
(`uri.alpn_list`):

| Carrier | H3 enabled | Otherwise |
|---|---|---|
| XHTTP `packet-up` | `h3,h2,http/1.1` | `h2,http/1.1` |
| XHTTP `stream-one` | `h3,h2` | `h2` |
| OWF (`owf://`) | `alpn` omitted (default `xhttp_h3`) | `alpn=h2` |

`stream-one` does not get `http/1.1`: over h1 the server answers `505` (hyper
cannot do full-duplex), so a client selecting h1 would fail on every redial.
For `owf://` with `public_scheme = wss` the generator writes `sni=<host>`
(without `fp=`, so the client chooses its platform fingerprint strategy,
`process_stable` / `fingerprint_profile_pin`; `alpn=h2` when H3 is not enabled);
with `public_scheme = ws` — `security=none` only for loopback hosts
(`127.0.0.1`, `::1`, `localhost`): OWF frames have no transport encryption of
their own, and `outline-client` rejects non-loopback plaintext `owf_url`.
Non-loopback `public_host` or `--node`/`nodes` with OWF active and
`public_scheme = ws` are rejected by the generator; use `wss` (TLS).
`cookie=<cookie_name>` is emitted only for a cookie name other than `"sid"`.
With `public_scheme = ws`, XHTTP links have no `alpn` parameter at all — ALPN is
a TLS extension. The `ws`/`wss` values of `public_scheme` are historical: they
mean HTTP/HTTPS, not a WebSocket carrier choice.

"H3 enabled" is computed like Rust (`effective_h3_listen`): `[server.h3]` has
`listen` set and h3 enabled — either a certificate pair exists (its own, or
inherited from `[server]`) or a non-empty `certs` array. `[server.h3].certs`
inherits `[server].certs` only when the key is omitted entirely; an explicit
`certs = []` opts out of inheritance.

In `<user>.json`, xray's `alpn` selects exactly one HTTP version, not a
preference list. Therefore three `xhttp` entries are generated per node: `h3`
and `h2` in `stream-one`, plus an `http/1.1` fallback in `packet-up` (`http/1.1`
cannot do bidirectional `stream-one`).

## Outbound order in `.json`

Proxy legs come first (with two nodes: six — `xhttp-h3`, `xhttp-h2` in
`stream-one` and `xhttp-h1` in `packet-up` per node), `direct` and `block` last.
Before the first probe, the `leastPing` balancer sends traffic to
`outbounds[0]`; if `direct` were there, the first ~30 seconds would bypass the
tunnel.

A consequence verified on a live core: if leg #1 is dead, the first connection
after startup fails, and from the second attempt the balancer relies on probes.
This is expected behavior.

Probes (`burstObservatory`) target `https://www.gstatic.com/generate_204` every
30 seconds with a 5-second timeout through the outbound being measured.

The subscription is built from the first non-padded `xhttp_vless` endpoint:
Xray cannot speak padding, and OWF is only for `outline-client`. Therefore
`<user>.json` stays on `VLESS` for Happ/Xray. If all `xhttp_vless` endpoints on
the server are padded, no `.json` is created.

## Android `outline-client` config (`<user>.toml`)

One `[[outline.uplinks]]` per node from `--node`, containing carriers chained
via `[[outline.uplinks.fallbacks]]`. All wires are expressed as share links —
the same ones as in `<user>.txt` — so the two forms cannot diverge, credentials
travel inside the link, and the uplink itself does not repeat them.

Generation chain order: `owf` (if the user has `owf_secret` and the server has
`kind = "owf"`) → `vless-xhttp stream-one` → `ss-xhttp stream-one` →
`vless-xhttp packet-up`. A missing endpoint or credential removes its wire.
The loader accepts split `xhttp_ss_tcp` / `xhttp_ss_udp` legs, but they do not
join the generated combined-path chain.

Unlike `.json`, ALPN does not multiply wires: `outline-client` reads the first
token as the requested mode and descends the carrier inside the wire itself
(`xhttp_h3 → xhttp_h2 → xhttp_h1`).

Generator defaults (`ws_toml.py` constants):

| Key | Value | Why |
|---|---|---|
| `[tun] path`, `mtu` | `"vpn"`, `1280` | TUN descriptor comes from `VpnService`; MTU `1280` (IPv6 minimum per RFC 8200) keeps inner UDP/QUIC packets within `H3 DATAGRAM` and must match `ServerProfile.TUN_MTU` |
| `[tun.tcp] sniffing` | `true` | the exit node must receive the domain, not a locally resolved IP |
| `[tun.tcp] carrier_migration` | `true` | without a server Session ID it has no effect |
| `[padding] enabled` | per rule below | |
| `[[uplink_group]] mode`, `routing_scope` | `active_passive`, `global` | one node carries all traffic, exit IP stays stable |
| `shared_resume` | `true` if the node has `[cluster] enabled` | graceful active-node switch |
| `reselect_interval` | `"6h"` | the only thing that returns a client from the fallback node: `auto_failback` is not emitted |
| `tun_wire_dial` | `true` | default is `false`, which sends every TUN dial to wire 0 and disables the fallback chain; on Android all traffic goes through TUN |
| `health_weighted_selection` | `true` | |
| `shuffle_wires` | `true` | chain is shuffled on load, primary carrier is not always one form |
| `shuffle_timer` | `30m` to `60m` | active-wire rotation period; stable sha256 of user and node, so regeneration does not change the file |

The mobile power profile (no warm standby or loss sampler, longer H2/QUIC
keepalives) is not written here: the app applies it itself
(`MobilePowerConfig.kt`).

### Probes

`[outline.probe]` mirrors the probe set of the `main` group on relay-a: a DNS
probe and TLS handshakes through the tunnel to the same five hosts, plus
`endpoint_check` — a bare-TCP walk of all wires that runs only after a cycle
that failed on every wire (a disabled exit is then declared dead immediately,
without walking carriers).

| Key | Value |
|---|---|
| `interval_secs` | `300` |
| `timeout_secs` | `10` |
| `min_failures` | `2` |
| `attempts` | `1` |
| `endpoint_check` / `endpoint_check_timeout_ms` | `true` / `2000` |
| `[outline.probe.dns]` | `1.1.1.1:53`, name `google.com` |
| `[outline.probe.tls] targets` | `www.instagram.com`, `www.youtube.com`, `www.googletagmanager.com`, `www.googlevideo.com`, `api.telegram.org` |

Without probes — and the profile used to be generated that way — `healthy`
is written only by the data plane, and a client whose uplinks all died at once
(SIM change, dead cell) cannot learn they returned; the UI has no latency to
show. That caused the perpetual "no link" on the phone.

A deliberate difference from relay-a is the interval: the fleet is probed every
10 seconds from the network over a wide channel, while a phone would pay for
that in battery and bandwidth on the mobile links this whole setup exists for.
Without traffic, recovered uplinks are noticed on the next probe cycle, within
300 seconds. `attempts = 1` for the same reason: `min_failures = 2` already
suppresses a single flap, and a second attempt would double the cost of every
cycle.

Three server settings change what the client actually gets; the generator
reports each disabled one with a `warning:` line:

| Setting in node `config.toml` | What the client gets | If disabled |
|---|---|---|
| `[session_resumption] enabled` | live-flow migration on carrier death | flow breaks |
| `[session_resumption] downlink_buffer_bytes` | downstream tail replay (warning recommends `65536`, matching the client ring) | migrated response has a hole |
| `[cluster] enabled` | `shared_resume` — graceful active-node switch | node switch breaks sessions with RST |

Padding is an endpoint attribute (`padded = true`) and follows the rule "padded
only, if any exist". For non-OWF carriers (`builtin_padding = false`): if at
least one of them is padded, the generator keeps only padded carriers in
`<user>.toml` and writes client `[padding] enabled = true`; otherwise it keeps
all non-OWF (plain) carriers and sets `[padding] enabled = false`.
`owf://` carriers (`builtin_padding = true`) carry built-in non-disableable
padding and always remain in the chain regardless of `[padding] enabled` (if
the chain is only `owf://`, `[padding] enabled = false`, because OWF pads on
its own). When `owf://` leads the chain, the generator sets
`shuffle_wires = false` (no `shuffle_timer`) so OWF stays the primary carrier
and `vless://` / `ss://` remain strictly fallback wires. Discarded plain legacy
paths are listed in a `warning:` line.

The format is pinned by fixtures in
[`golden/expected-ws/`](golden/expected-ws/) — byte-identical copies of
`both.toml` and `ss-only.toml` from `golden/expected/`. That the fixture is a
loadable config, not merely valid TOML, is checked by the Rust test
`generated_android_config_fixture_loads`
(`bins/outline-client/src/config/tests/mod.rs`): the `outline-client` schema
uses `deny_unknown_fields`, so one extra key would crash the binary on startup.

## Tests

```bash
python3 -B -m unittest discover -s access-keys -p "test_*.py"
```

Tests use only stdlib, no network and temporary output directories.
`GoldenCorpusTest` checks the whole artifact set, and per-format tests are
`test_uri.py` (including `owf://`), `test_artifacts.py` (`.txt`),
`test_xray_json.py` (`.json`) and `test_ws_toml.py` (`.toml`).

The golden corpus is the source of truth: if a golden test fails, the generator
is wrong, or it is an intentional format change and the golden diff belongs in
the same commit as the generator change. The re-snapshot command is in
[golden/README.md](golden/README.md#regenerate).

## Roll out and inspect subscriptions

Roll out only with owner approval, through the external infrastructure
repository, one node at a time. No service restart is needed: files are written
and nginx serves them from disk. On the node the generator is invoked from
`/opt/outline/outline-server/save-keys.sh` instead of the former
`outline-server --write-access-keys-dir`.

The generator has no built-in directory default and works only on a node where
the path is configured. Once per node:

```bash
# 1) add the directory to config.toml under [access_keys]
#    write_dir = "/var/www/html/<keys-dir>/"
# 2) verify the generator sees it without writing anything
sudo /opt/outline/access-keys/generate_keys.py --dry-run
```

`--out-dir` overrides the config and is for one-off generation to the side.

2026-08-11 rollout (fleet as of that date; `exit-e` has since been retired,
`exit-d` and `exit-c` are unreachable from Russia):

| Nodes | `--node` | Served |
|---|---|---|
| `relay-a`, `relay-b` | default, relay-a+relay-b pair | yes, mobile client entry |
| `exit-a`, `exit-b`, `exit-d`, `exit-c`, `exit-e` | own host | yes |
| `home-a`, `home-b` | `ss.fleet.example` | no — nginx is disabled there |

On `home-a` / `home-b` there is exactly one user — the service account
`cloud`, through which relay nodes hold reverse uplinks; they take its
credentials from their own configs, not from the published file. Artifacts are
generated to disk there so the link is at hand, but not published: that would
require starting a web server on the home address. `public_host` there is
`ss.fleet.example`, and the link port is 443, while 5443 (`home-b`) and 6443
(`home-a`) are forwarded publicly.

`exit-c`, `home-a` and `home-b` had no `rsync` — files were uploaded via
`tar czf - … | ssh … tar xzf -`. `home-a` runs `sshguard`, which bans all
traffic from an IP after a series of connections: use
`ssh -o ControlMaster=auto -o ControlPath=… -o ControlPersist=10m`.

What the rollout found on the nodes:

- on `exit-b` and `exit-e`, `url_base` pointed to a directory different from
  where `save-keys.sh` wrote; stale files were served while current ones sat
  next to them. Both were aligned to one directory (the one in
  `[access_keys] write_dir`);
- on `exit-a`, `exit-c`, `exit-d`, artifacts had not been updated for months
  and diverged from config (on `exit-e`, all 62 diverged — paths and
  credentials had been rotated there);
- directories accumulated files from old naming schemes
  (`<user>-vless.conf`) and deleted users. Before cleanup they were archived
  under `/var/backups/`.

## Subscription headers

Nginx adds `profile-title` and `profile-update-interval` (`12`) headers — the
block in [`nginx-subscription-headers.conf`](nginx-subscription-headers.conf) is
inserted into the `server` block of `sites-available/fleet.example`. It covers
`.json`, `.toml` and `.txt`; `.conf`/`.yaml` are no longer generated.

The block is inserted only on relay-a and relay-b (mobile client entry).
`exit-a` / `exit-b` do not have it, so all forms there are served without
headers.

Note: check headers with `--resolve` against a specific node.
`cloud.fleet.example` resolves to both cloud nodes, and a plain `curl` may hit
the neighbor where the change has not been applied yet and report "no headers".

```bash
curl -sS -D- -o /dev/null --resolve cloud.fleet.example:443:127.0.0.1 \
  https://cloud.fleet.example/<keys-dir>/<user>.toml | grep -i profile-
```

Provisioning scripts derive the key directory from `[access_keys] write_dir`,
and if it is missing — from `save-keys.sh` (`--out-dir`, then
`--write-access-keys-dir`): all three forms occurred on nodes.

## Known blind spot

Observatory probes follow the same outbound as traffic and detect node/path
failures, but cannot detect traffic escaping the tunnel while nodes remain
reachable. The historical 2026-08-11 loss of an `ip rule` on `ws0` after a
`systemd-networkd` change is an example of a failure that could still probe
green.
