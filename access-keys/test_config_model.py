#!/usr/bin/env python3
"""Tests for config_model.py. Stdlib only; no network, no node access."""

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import config_model as cm  # noqa: E402

GOLDEN = HERE / "golden" / "config.toml"


def by_name(server, name):
    return next(u for u in server.users if u.name == name)


class RemovedCarrierTest(unittest.TestCase):
    def test_removed_and_unknown_endpoint_kinds_are_rejected(self):
        for kind in ("ws_ss", "ws_ss_tcp", "ws_ss_udp", "ws_vless", "unknown"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "config.toml"
                path.write_text(
                    '[access_keys]\npublic_host = "edge.example"\n'
                    f'[[endpoint]]\npath = "/carrier"\nkind = "{kind}"\n',
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(SystemExit, "kind"):
                    cm.load(path)

    def test_removed_file_extension_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(
                '[access_keys]\npublic_host = "edge.example"\nfile_extension = ".conf"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(SystemExit, "file_extension"):
                cm.load(path)


class LoadTest(unittest.TestCase):
    def setUp(self):
        self.server = cm.load(GOLDEN)

    def test_reads_the_access_keys_section(self):
        ak = self.server.access_keys
        self.assertEqual(ak.public_host, "keys.example.com")
        self.assertEqual(ak.public_scheme, "wss")
        self.assertEqual(ak.url_base, "https://keys.example.com/SECRET")
        self.assertFalse(hasattr(ak, "file_extension"))

    def test_write_dir_is_none_when_the_config_does_not_set_it(self):
        # The golden config names no output directory: the served path is a
        # secret and never lives in this repository.
        self.assertIsNone(self.server.access_keys.write_dir)

    def test_print_is_not_carried_into_the_model(self):
        # The golden config sets `print = false`; the generator has no report
        # for it to gate, so the field must not exist rather than sit unused.
        self.assertFalse(hasattr(self.server.access_keys, "print_report"))

    def test_disabled_user_is_dropped(self):
        self.assertNotIn("disabled", [u.name for u in self.server.users])

    def test_users_carry_no_paths(self):
        # Users are pure credentials now; carriers live in [[endpoint]].
        user = by_name(self.server, "both")
        for field in ("ws_path_tcp", "ws_path_ss", "ws_path_vless", "xhttp_path_ss"):
            self.assertFalse(hasattr(user, field), field)

    def test_loads_endpoints_in_config_order(self):
        self.assertEqual(
            [(e.kind, e.path) for e in self.server.endpoints],
            [
                ("xhttp_ss", "/GLOBAL/ssx"),
                ("xhttp_vless", "/GLOBAL/xhttp"),
                ("xhttp_vless", "/GLOBAL/xhttp-plain"),
            ],
        )

    def test_endpoint_padded_flag_is_read(self):
        by_kind = {}
        for e in self.server.endpoints:
            by_kind.setdefault(e.kind, e)  # first of each kind
        # Combined SS and the first VLESS carrier are padded.
        self.assertTrue(by_kind["xhttp_ss"].padded)
        self.assertTrue(by_kind["xhttp_vless"].padded)
        plain = [e.path for e in self.server.endpoints if e.kind.endswith("_vless") and not e.padded]
        self.assertEqual(plain, ["/GLOBAL/xhttp-plain"])

    def test_endpoints_of_kind_filters_and_preserves_order(self):
        vless = cm.endpoints_of_kind(self.server, "xhttp_vless")
        self.assertEqual(
            [e.kind for e in vless], ["xhttp_vless", "xhttp_vless"]
        )
        self.assertEqual(cm.endpoints_of_kind(self.server, "xhttp_ss")[0].path, "/GLOBAL/ssx")
        self.assertEqual(cm.endpoints_of_kind(self.server, "nonexistent"), [])

    def test_method_falls_back_to_the_shadowsocks_section(self):
        self.assertEqual(by_name(self.server, "both").method, "chacha20-ietf-poly1305")

    def test_per_user_method_wins(self):
        self.assertEqual(
            by_name(self.server, "own-method").method, "2022-blake3-chacha20-poly1305"
        )

    def test_filename_is_sanitised(self):
        self.assertEqual(
            by_name(self.server, "needs sanitising/1").filename, "needs_sanitising_1"
        )

    def test_h3_is_on_because_the_h3_table_inherits_the_tcp_certs(self):
        # [server.h3] sets only `listen`; its cert array is absent, so it
        # inherits [server]'s pair. That is what puts h3 in the ALPN list.
        self.assertTrue(self.server.alpn_has_h3)


class UrlBaseDerivationTest(unittest.TestCase):
    """`url_base` is `public_host` + the served directory, so it need not be said twice."""

    def load_text(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text, encoding="utf-8")
            return cm.load(path)

    USERS = """
[[users]]
id = "u"
password = "p"
"""

    def test_derived_from_host_and_write_dir(self):
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'write_dir = "/var/www/html/SECRET/"\n' + self.USERS
        )
        self.assertEqual(server.access_keys.url_base, "https://h.example.com/SECRET")

    def test_explicit_url_base_wins(self):
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'url_base = "https://other.example.com/ELSEWHERE"\n'
            'write_dir = "/var/www/html/SECRET/"\n' + self.USERS
        )
        self.assertEqual(
            server.access_keys.url_base, "https://other.example.com/ELSEWHERE"
        )

    def test_plain_ws_scheme_derives_http(self):
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\npublic_scheme = "ws"\n'
            'write_dir = "/var/www/html/SECRET/"\n' + self.USERS
        )
        self.assertEqual(server.access_keys.url_base, "http://h.example.com/SECRET")

    def test_trailing_slash_does_not_leak_into_the_url(self):
        without = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'write_dir = "/var/www/html/SECRET"\n' + self.USERS
        )
        self.assertEqual(without.access_keys.url_base, "https://h.example.com/SECRET")

    def test_nested_directory_keeps_the_whole_path_below_the_webroot(self):
        # Taking only the last segment would build /prod instead of /keys/prod:
        # artifacts written correctly, links pointing nowhere, no error.
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'write_dir = "/var/www/html/keys/prod/"\n' + self.USERS
        )
        self.assertEqual(server.access_keys.url_base, "https://h.example.com/keys/prod")

    def test_directory_outside_the_webroot_derives_nothing(self):
        # The URL path cannot be known from a filesystem path alone; refuse
        # loudly (no links at all) rather than inventing a wrong one.
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'write_dir = "/srv/elsewhere/SECRET"\n' + self.USERS
        )
        self.assertIsNone(server.access_keys.url_base)

    def test_webroot_itself_derives_nothing(self):
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'write_dir = "/var/www/html"\n' + self.USERS
        )
        self.assertIsNone(server.access_keys.url_base)

    def test_no_write_dir_leaves_url_base_unset(self):
        # Nothing to derive from: the user gets no subscription URLs.
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n' + self.USERS
        )
        self.assertIsNone(server.access_keys.url_base)

    def test_scheme_defaults_to_wss_when_absent(self):
        server = self.load_text(
            '[access_keys]\npublic_host = "h.example.com"\n'
            'write_dir = "/var/www/html/SECRET"\n' + self.USERS
        )
        self.assertEqual(server.access_keys.public_scheme, "wss")


class SanitizeTest(unittest.TestCase):
    def test_keeps_safe_characters(self):
        self.assertEqual(cm.sanitize_filename("a.b_c-1"), "a.b_c-1")

    def test_replaces_everything_else(self):
        self.assertEqual(cm.sanitize_filename("a/b c:d"), "a_b_c_d")

    def test_empty_becomes_user(self):
        self.assertEqual(cm.sanitize_filename(""), "user")


class WriteDirTest(unittest.TestCase):
    def test_write_dir_is_read_from_the_access_keys_section(self):
        text = (
            '[access_keys]\npublic_host = "h"\nwrite_dir = "/var/www/html/KEYS"\n'
            '\n[[users]]\nid = "u"\npassword = "p"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text, encoding="utf-8")
            server = cm.load(path)
        self.assertEqual(server.access_keys.write_dir, "/var/www/html/KEYS")


class H3DetectionTest(unittest.TestCase):
    BASE = """
[access_keys]
public_host = "h"

[[users]]
id = "u"
password = "p"
"""

    def load_text(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text, encoding="utf-8")
            return cm.load(path)

    def test_no_h3_table_means_no_h3(self):
        server = self.load_text(
            '[server]\nlisten = ":443"\ncert_path = "c"\nkey_path = "k"\n' + self.BASE
        )
        self.assertFalse(server.alpn_has_h3)

    def test_h3_listen_without_any_cert_means_no_h3(self):
        server = self.load_text(
            '[server]\nlisten = ":443"\n[server.h3]\nlisten = ":443"\n' + self.BASE
        )
        self.assertFalse(server.alpn_has_h3)

    def test_explicit_empty_cert_array_opts_out_of_inheritance(self):
        text = (
            '[server]\nlisten = ":443"\n'
            '[[server.certs]]\ncert_path = "c"\nkey_path = "k"\n'
            '[server.h3]\nlisten = ":443"\ncerts = []\n' + self.BASE
        )
        self.assertFalse(self.load_text(text).alpn_has_h3)

    def test_h3_certs_absent_inherits_the_tcp_array(self):
        text = (
            '[server]\nlisten = ":443"\n'
            '[[server.certs]]\ncert_path = "c"\nkey_path = "k"\n'
            '[server.h3]\nlisten = ":443"\n' + self.BASE
        )
        self.assertTrue(self.load_text(text).alpn_has_h3)

    def test_h3_enabled_but_no_listen_means_no_h3_in_alpn(self):
        text = (
            '[server]\nlisten = ":443"\ncert_path = "c"\nkey_path = "k"\n[server.h3]\n'
            + self.BASE
        )
        self.assertFalse(self.load_text(text).alpn_has_h3)


class ServerFeaturesTest(unittest.TestCase):
    BASE = """
[access_keys]
public_host = "keys.example.com"

[[users]]
id = "alice"
password = "pw"
"""

    def load_body(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(body, encoding="utf-8")
            return cm.load(path)

    def test_features_default_to_off(self):
        server = self.load_body(self.BASE)
        self.assertEqual(server.endpoints, ())
        self.assertFalse(server.session_resumption.enabled)
        self.assertEqual(server.session_resumption.downlink_buffer_bytes, 0)
        self.assertFalse(server.cluster_enabled)

    def test_endpoint_padded_defaults_to_false(self):
        server = self.load_body(
            self.BASE
            + """
[[endpoint]]
path = "/ss"
kind = "xhttp_ss"
"""
        )
        self.assertEqual(len(server.endpoints), 1)
        self.assertFalse(server.endpoints[0].padded)

    def test_reads_session_resumption(self):
        server = self.load_body(
            self.BASE
            + """
[session_resumption]
enabled = true
downlink_buffer_bytes = 65536
"""
        )
        self.assertTrue(server.session_resumption.enabled)
        self.assertEqual(server.session_resumption.downlink_buffer_bytes, 65536)

    def test_cluster_needs_explicit_enabled(self):
        without_flag = self.load_body(
            self.BASE
            + """
[cluster]
shard_id = 1
"""
        )
        self.assertFalse(without_flag.cluster_enabled)

        enabled = self.load_body(
            self.BASE
            + """
[cluster]
enabled = true
shard_id = 1
"""
        )
        self.assertTrue(enabled.cluster_enabled)


class NodesConfigTest(unittest.TestCase):
    BASE = """
[[users]]
id = "alice"
password = "pw"
"""

    def load_body(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(body, encoding="utf-8")
            return cm.load(path)

    def test_nodes_defaults_to_none_when_absent(self):
        server = self.load_body('[access_keys]\npublic_host = "h.example"\n' + self.BASE)
        self.assertIsNone(server.access_keys.nodes)

    def test_reads_and_trims_access_keys_nodes(self):
        server = self.load_body(
            '[access_keys]\npublic_host = "h.example"\n'
            'nodes = [" relay-a.fleet.example ", "relay-b.fleet.example"]\n'
            + self.BASE
        )
        self.assertEqual(
            server.access_keys.nodes,
            ("relay-a.fleet.example", "relay-b.fleet.example"),
        )

    def test_empty_nodes_list_becomes_none(self):
        server = self.load_body(
            '[access_keys]\npublic_host = "h.example"\nnodes = []\n' + self.BASE
        )
        self.assertIsNone(server.access_keys.nodes)

    def test_rejects_non_list_or_blank_nodes(self):
        with self.assertRaises(SystemExit):
            self.load_body('[access_keys]\npublic_host = "h"\nnodes = "bad"\n' + self.BASE)
        with self.assertRaises(SystemExit):
            self.load_body('[access_keys]\npublic_host = "h"\nnodes = ["  "]\n' + self.BASE)

    def test_tracks_disabled_users(self):
        server = self.load_body(
            '[access_keys]\npublic_host = "h"\n'
            '[[users]]\nid = "on"\npassword = "p"\n'
            '[[users]]\nid = "off"\npassword = "p"\nenabled = false\n'
        )
        self.assertEqual([u.name for u in server.users], ["on"])
        self.assertEqual(server.disabled_users, frozenset({"off"}))


class OwfConfigModelTest(unittest.TestCase):
    VALID_SECRET = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

    def load_body(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(body, encoding="utf-8")
            return cm.load(path)

    def test_loads_owf_only_user_and_owf_endpoint(self):
        server = self.load_body(
            f"""
[access_keys]
public_host = "keys.example.com"

[[endpoint]]
path = "/api/v1/sync"
kind = "owf"

[[endpoint]]
path = "/api/v2/sync"
kind = "owf"
cookie_name = "__Host-s"

[[users]]
id = "owf-only"
owf_secret = "{self.VALID_SECRET}"
"""
        )
        self.assertEqual(len(server.users), 1)
        user = server.users[0]
        self.assertEqual(user.name, "owf-only")
        self.assertIsNone(user.password)
        self.assertIsNone(user.vless_id)
        self.assertEqual(user.owf_secret, self.VALID_SECRET)
        self.assertEqual(len(server.endpoints), 2)
        self.assertTrue(server.endpoints[0].padded)
        self.assertEqual(server.endpoints[0].cookie_name, "sid")
        self.assertEqual(server.endpoints[1].cookie_name, "__Host-s")

    def test_plain_ws_scheme_rejects_non_loopback_public_host_with_owf(self):
        for host in ("keys.example.com", "203.0.113.10", "[2001:db8::1]"):
            with self.subTest(host=host):
                with self.assertRaises(SystemExit):
                    self.load_body(
                        f"""
[access_keys]
public_host = "{host}"
public_scheme = "ws"

[[endpoint]]
path = "/api/v1/sync"
kind = "owf"

[[users]]
id = "owf-only"
owf_secret = "{self.VALID_SECRET}"
"""
                    )

    def test_plain_ws_scheme_allows_loopback_public_host_with_owf(self):
        for host in ("127.0.0.1", "localhost", "[::1]", "localhost:8080"):
            with self.subTest(host=host):
                server = self.load_body(
                    f"""
[access_keys]
public_host = "{host}"
public_scheme = "ws"

[[endpoint]]
path = "/api/v1/sync"
kind = "owf"

[[users]]
id = "owf-only"
owf_secret = "{self.VALID_SECRET}"
"""
                )
                self.assertEqual(server.access_keys.public_scheme, "ws")

    def test_plain_ws_scheme_without_owf_stays_allowed_on_public_hosts(self):
        server = self.load_body(
            """
[access_keys]
public_host = "keys.example.com"
public_scheme = "ws"

[[users]]
id = "ss-only"
password = "pw"
"""
        )
        self.assertEqual(server.access_keys.public_scheme, "ws")

    def test_rejects_invalid_owf_secret(self):
        for bad_secret in (
            "too-short",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # padded
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!",  # non-base64url
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",  # 44 chars
        ):
            with self.subTest(secret=bad_secret):
                with self.assertRaises(SystemExit):
                    self.load_body(
                        f"""
[access_keys]
public_host = "keys.example.com"

[[users]]
id = "bad"
owf_secret = "{bad_secret}"
"""
                    )

    def test_rejects_owf_endpoint_with_padded_false(self):
        with self.assertRaises(SystemExit):
            self.load_body(
                f"""
[access_keys]
public_host = "keys.example.com"

[[endpoint]]
path = "/api/v1/sync"
kind = "owf"
padded = false

[[users]]
id = "alice"
owf_secret = "{self.VALID_SECRET}"
"""
            )

    def test_rejects_invalid_or_reserved_owf_cookie_name(self):
        for bad_cookie in ("auth_attempts", "cf clearance", "a;b", "a=b"):
            with self.subTest(cookie=bad_cookie):
                with self.assertRaises(SystemExit):
                    self.load_body(
                        f"""
[access_keys]
public_host = "keys.example.com"

[[endpoint]]
path = "/api/v1/sync"
kind = "owf"
cookie_name = "{bad_cookie}"

[[users]]
id = "alice"
owf_secret = "{self.VALID_SECRET}"
"""
                    )

    def test_rejects_owf_endpoint_with_dot_segments_or_invalid_chars(self):
        for bad_path in ("/api/../sync", "/api/./sync", "/api/%2e%2e/sync", "/api/v1?x=1", "/api/v1#frag"):
            with self.subTest(path=bad_path):
                with self.assertRaises(SystemExit):
                    self.load_body(
                        f"""
[access_keys]
public_host = "keys.example.com"

[[endpoint]]
path = "{bad_path}"
kind = "owf"

[[users]]
id = "alice"
owf_secret = "{self.VALID_SECRET}"
"""
                    )


if __name__ == "__main__":
    unittest.main()
