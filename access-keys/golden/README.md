# Golden corpus

[Русский](README.ru.md)

For generator developers: this directory is a byte-for-byte snapshot produced
by `generate_keys.py` from the synthetic [config.toml](config.toml).
All credentials are fake. The corpus anchors the Python generator; it is no
longer a Rust/Python equivalence test. The golden corpus is the source of
truth: if a golden test fails, the Python generator is wrong — or it is an
intentional format change, in which case the golden diff belongs in the same
commit as the generator change.

## Coverage

Users are credentials without per-user paths. Global endpoints provide paths,
kinds and per-endpoint padding:

| Path | Kind | Padding / use |
|---|---|---|
| `/GLOBAL/ssx` | `xhttp_ss` | Padded combined SS |
| `/GLOBAL/xhttp` | `xhttp_vless` | Padded VLESS |
| `/GLOBAL/xhttp-plain` | `xhttp_vless` | Plain VLESS for Xray |

The generated TOML enables padding and drops the plain VLESS fallback, with a
warning in the report. Xray JSON uses that plain endpoint because it cannot
speak carrier padding. H3 is enabled and `url_base` is explicit.

Five users are enabled; `disabled` produces nothing:

| User | Coverage |
|---|---|
| `ss-only` | SS credentials, no JSON |
| `vless-only` | VLESS credentials, no SS links |
| `both` | All three files |
| `own-method` | Per-user cipher override |
| `needs sanitising/1` | Sanitized filename `needs_sanitising_1` |
| `disabled` | Disabled user excluded |

The former `own-paths` user is absent because paths belong to global endpoints.
WS endpoints, `file_extension`, Outline App `.conf` and `ssconf://` have been
removed. TOML and JSON snapshots remain unchanged: they already used XHTTP/OWF.

## Layout

- `expected/`: 13 generated `.json`, `.toml` and `.txt` artifacts.
  `test_generate_keys.GoldenCorpusTest` checks the entire set; JSON, TOML and
  artifact tests check individual formats.
- `expected-ws/`: historical App Config name; byte-identical copies of
  `both.toml` and `ss-only.toml` from `expected/`. They serve as fixtures for
  `test_ws_toml.py::FixtureTest`, and `both.toml` is additionally loaded by the
  real `outline-client` config loader in
  `generated_android_config_fixture_loads`
  (`bins/outline-client/src/config/tests/mod.rs`): its `deny_unknown_fields`
  schema catches format drift that would crash the binary on startup.
- `expected-users.txt`: reference stdout report, with repository-relative paths.
  It is not read by a test and must be refreshed when reporting changes.

Per-carrier URIs are anchored through `.txt`, not separate `.conf` files.

## Regenerate

From the repository root, after reviewing the intended format change:

```bash
python3 -B access-keys/generate_keys.py \
  --config access-keys/golden/config.toml \
  --out-dir access-keys/golden/expected \
  --prune \
  > access-keys/golden/expected-users.txt

mkdir -p access-keys/golden/expected-ws
cp access-keys/golden/expected/both.toml \
   access-keys/golden/expected/ss-only.toml \
   access-keys/golden/expected-ws/

python3 -B -m unittest discover -s access-keys -p "test_*.py"
```

The prune step removes stale managed artifacts in this synthetic directory.
For comparison before replacing snapshots, generate into a new temporary
directory and inspect the diff first. A local warning about missing `www-data`
group is written to stderr, not the reference stdout report.
