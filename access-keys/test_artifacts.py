#!/usr/bin/env python3
"""Golden comparison for the artifacts this module assembles.

The Python generator is the source of truth now that Rust generation is gone;
golden/expected is its byte-for-byte snapshot. This file pins the two artifact
kinds `artifacts` owns — the Outline `.conf` and the `.txt` URL list. The
`.json` and `.toml` are pinned by test_xray_json and test_ws_toml; the whole
set is pinned by test_generate_keys.GoldenCorpusTest.
"""

import sys
import unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import artifacts  # noqa: E402
import config_model as cm  # noqa: E402

GOLDEN = HERE / "golden" / "config.toml"
EXPECTED = HERE / "golden" / "expected"


class GoldenTest(unittest.TestCase):
    """The Outline `.conf` and `.txt` artifacts match the golden corpus.

    `legacy_artifacts` still feeds `user_urls`, so its per-carrier URIs stay
    anchored byte-for-byte through every `<user>.txt` even though the generator
    no longer emits a file per carrier.
    """

    def setUp(self):
        self.server = cm.load(GOLDEN)
        self.ak = self.server.access_keys

    def test_conf_matches_the_golden_corpus(self):
        for user in self.server.users:
            content = artifacts.outline_artifact(user, self.server)
            path = EXPECTED / f"{user.filename}{self.ak.file_extension}"
            with self.subTest(user=user.filename):
                if content is None:
                    self.assertFalse(path.exists())
                else:
                    self.assertEqual(content, path.read_text(encoding="utf-8"))

    def test_txt_matches_the_golden_corpus(self):
        for user in self.server.users:
            urls = artifacts.user_urls(user, self.server)
            path = EXPECTED / f"{user.filename}.txt"
            with self.subTest(user=user.filename):
                if urls:
                    self.assertEqual(
                        "\n".join(urls) + "\n", path.read_text(encoding="utf-8")
                    )
                else:
                    self.assertFalse(path.exists())


class UserUrlsTest(unittest.TestCase):
    def setUp(self):
        self.server = cm.load(GOLDEN)
        self.ak = self.server.access_keys

    def user(self, name):
        return next(u for u in self.server.users if u.name == name)

    def test_txt_starts_with_ssconf_then_lists_every_uri(self):
        lines = artifacts.user_urls(self.user("both"), self.server)
        self.assertTrue(lines[0].startswith("ssconf://"))
        self.assertEqual(len(lines), 7)
        self.assertEqual(
            [line.split("#", 1)[1] for line in lines[1:]],
            [
                "keys:both-ss-xhttp-packet-up",
                "keys:both-ss-xhttp-stream-one",
                "keys:both-vless-xhttp-packet-up",
                "keys:both-vless-xhttp-stream-one",
                "keys:both-vless-xhttp-packet-up",
                "keys:both-vless-xhttp-stream-one",
            ],
        )
        self.assertFalse(any("type=ws" in line for line in lines))

    def test_txt_lines_are_exactly_the_legacy_uris(self):
        # The .txt file must be a repackaging, never a re-rendering.
        user = self.user("both")
        legacy = artifacts.legacy_artifacts(user, self.server)
        uris = [
            a.content.rstrip("\n")
            for a in legacy
            if a.content.startswith(("ss://", "vless://"))
        ]
        lines = artifacts.user_urls(user, self.server)
        self.assertEqual(lines[1:], uris)

    def test_vless_only_user_has_no_ssconf_line(self):
        lines = artifacts.user_urls(self.user("vless-only"), self.server)
        self.assertFalse(any(line.startswith("ssconf://") for line in lines))
        self.assertEqual(len(lines), 4)

    def test_ss_only_user_has_no_vless_lines(self):
        lines = artifacts.user_urls(self.user("ss-only"), self.server)
        self.assertFalse(any("vless" in line for line in lines))


class UrlHelpersTest(unittest.TestCase):
    def setUp(self):
        self.server = cm.load(GOLDEN)
        self.ak = self.server.access_keys

    def test_no_subscription_when_every_vless_endpoint_is_padded(self):
        server = replace(
            self.server,
            endpoints=(
                cm.Endpoint("/PAD/xhttp", "xhttp_vless", True),
                cm.Endpoint("/PLAIN/vless", "ws_vless", False),
            ),
        )
        self.assertFalse(artifacts.has_subscription(self.user("both"), server))
        self.assertTrue(artifacts.has_subscription(self.user("both"), self.server))

    def user(self, name):
        return next(u for u in self.server.users if u.name == name)

    def test_config_url_uses_the_sanitised_filename(self):
        self.assertEqual(
            artifacts.config_url(self.user("both"), self.ak),
            "https://keys.example.com/SECRET/both.conf",
        )

    def test_outline_url_is_the_ssconf_form(self):
        self.assertEqual(
            artifacts.outline_url(self.user("both"), self.ak),
            "ssconf://keys.example.com/SECRET/both.conf",
        )

    def test_outline_url_absent_without_a_password(self):
        self.assertIsNone(artifacts.outline_url(self.user("vless-only"), self.ak))

    def test_happ_url_points_at_the_json_subscription(self):
        self.assertEqual(
            artifacts.happ_url(self.user("both"), self.server),
            "https://keys.example.com/SECRET/both.json",
        )

    def test_happ_url_keeps_the_json_extension_regardless_of_file_extension(self):
        # file_extension applies to the Outline artifact only; the subscription
        # is always <user>.json.
        self.assertTrue(artifacts.happ_url(self.user("both"), self.server).endswith(".json"))

    def test_happ_url_absent_without_a_vless_subscription(self):
        self.assertIsNone(artifacts.happ_url(self.user("ss-only"), self.server))

    def test_happ_url_uses_the_sanitised_filename(self):
        self.assertEqual(
            artifacts.happ_url(self.user("needs sanitising/1"), self.server),
            "https://keys.example.com/SECRET/needs_sanitising_1.json",
        )

    def test_ws_url_points_at_the_toml_config(self):
        self.assertEqual(
            artifacts.ws_url(self.user("both"), self.server),
            "https://keys.example.com/SECRET/both.toml",
        )

    def test_ws_url_covers_an_ss_only_user(self):
        # The outline-client chain also carries SS wires, so an SS-only user gets a
        # config even though they get no Xray subscription.
        self.assertEqual(
            artifacts.ws_url(self.user("ss-only"), self.server),
            "https://keys.example.com/SECRET/ss-only.toml",
        )

    def test_no_ws_url_without_wires(self):
        # A user with no credential dials nothing, whatever endpoints exist.
        bare = replace(self.user("ss-only"), password=None, vless_id=None)
        self.assertIsNone(artifacts.ws_url(bare, self.server))

    def test_no_outline_without_the_split_legs(self):
        # Strip the split SS legs: Outline needs both, so the .conf and its
        # ssconf line disappear even for a password user.
        legless = replace(
            self.server,
            endpoints=tuple(
                e for e in self.server.endpoints if e.kind not in ("ws_ss_tcp", "ws_ss_udp")
            ),
        )
        self.assertIsNone(artifacts.outline_artifact(self.user("both"), legless))
        self.assertFalse(artifacts.has_outline(self.user("both"), legless))
        lines = artifacts.user_urls(self.user("both"), legless)
        self.assertFalse(any(line.startswith("ssconf://") for line in lines))


class OwfArtifactsTest(unittest.TestCase):
    VALID_SECRET = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

    def setUp(self):
        base = cm.load(GOLDEN)
        self.owf_ep = cm.Endpoint("/api/v1/sync", "owf", True, cookie_name="__Host-s")
        self.server = replace(base, endpoints=base.endpoints + (self.owf_ep,))
        self.owf_only = cm.User(
            name="owf-only",
            filename="owf-only",
            password=None,
            method=cm.DEFAULT_METHOD,
            vless_id=None,
            owf_secret=self.VALID_SECRET,
        )
        self.combined = replace(
            next(u for u in base.users if u.name == "both"),
            owf_secret=self.VALID_SECRET,
        )

    def test_owf_only_user_gets_owf_url_and_no_json_or_happ_url(self):
        self.assertFalse(artifacts.has_subscription(self.owf_only, self.server))
        self.assertIsNone(artifacts.happ_url(self.owf_only, self.server))
        self.assertIsNone(artifacts.outline_url(self.owf_only, self.server.access_keys))
        self.assertEqual(
            artifacts.ws_url(self.owf_only, self.server),
            "https://keys.example.com/SECRET/owf-only.toml",
        )
        self.assertEqual(
            artifacts.txt_url(self.owf_only, self.server),
            "https://keys.example.com/SECRET/owf-only.txt",
        )
        urls = artifacts.user_urls(self.owf_only, self.server)
        self.assertEqual(
            urls,
            [
                f"owf://{self.VALID_SECRET}@keys.example.com:443/api/v1/sync"
                "?sni=keys.example.com&fp=chrome&cookie=__Host-s#keys:owf-only-owf"
            ],
        )

    def test_combined_user_includes_owf_and_drops_ws_in_legacy_artifacts_and_user_urls(self):
        legacy = artifacts.legacy_artifacts(self.combined, self.server)
        names = {a.name for a in legacy}
        self.assertIn("both", names)
        self.assertIn("both-owf", names)
        self.assertNotIn("both-ss-ws", names)
        self.assertNotIn("both-vless-ws", names)
        owf_arts = [a for a in legacy if a.name == "both-owf"]
        self.assertEqual(len(owf_arts), 1)
        self.assertTrue(owf_arts[0].content.startswith("owf://"))
        urls = artifacts.user_urls(self.combined, self.server)
        self.assertTrue(any(u.startswith("ssconf://") for u in urls))
        self.assertTrue(any(u.startswith("owf://") for u in urls))
        self.assertTrue(any(u.startswith("vless://") for u in urls))
        self.assertTrue(any(u.startswith("ss://") for u in urls))
        self.assertFalse(any("type=ws" in u for u in urls))

    def test_owf_secret_without_owf_endpoint_falls_back_without_ws_in_user_urls(self):
        base = cm.load(GOLDEN)
        combined_no_ep = replace(
            next(u for u in base.users if u.name == "both"),
            owf_secret=self.VALID_SECRET,
        )
        urls = artifacts.user_urls(combined_no_ep, base)
        self.assertFalse(any("type=ws" in u for u in urls))
        self.assertFalse(any(u.startswith("owf://") for u in urls))
        self.assertTrue(any(u.startswith("ssconf://") for u in urls))
        self.assertTrue(any("type=xhttp" in u for u in urls))


if __name__ == "__main__":
    unittest.main()
