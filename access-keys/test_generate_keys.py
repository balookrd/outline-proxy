#!/usr/bin/env python3
"""Tests for the CLI: supported files per user, atomic writes, the report."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import generate_keys as gk  # noqa: E402

GOLDEN = HERE / "golden" / "config.toml"
GOLDEN_DIR = HERE / "golden" / "expected"


def run(out_dir, *extra):
    return gk.main(["--config", str(GOLDEN), "--out-dir", str(out_dir), *extra])


class XhttpArtifactContractTest(unittest.TestCase):
    def make_config(self, root):
        path = root / "config.toml"
        path.write_text(
            '[access_keys]\npublic_host = "edge.example"\n'
            'url_base = "https://edge.example/keys"\n'
            '[[endpoint]]\npath = "/ss"\nkind = "xhttp_ss"\n'
            '[[endpoint]]\npath = "/vless"\nkind = "xhttp_vless"\n'
            '[[users]]\nid = "active"\npassword = "fake-password"\n'
            'vless_id = "11111111-1111-4111-8111-111111111111"\n',
            encoding="utf-8",
        )
        return path

    def test_xhttp_only_writes_supported_formats_and_report_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = self.make_config(root)
            out = root / "out"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(gk.main(["--config", str(path), "--out-dir", str(out),
                                          "--json-report"]), 0)
            report = json.loads(stdout.getvalue())
            self.assertEqual(sorted(p.name for p in out.iterdir()),
                             ["active.json", "active.toml", "active.txt"])
            self.assertNotIn("outline_url", report["users"][0])
            self.assertNotIn("written_conf", report["users"][0])
            self.assertNotIn("ssconf://", (out / "active.txt").read_text())

    def test_links_json_has_no_outline_url_or_conf_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.make_config(Path(tmp))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(gk.main(["--config", str(path), "--user", "active",
                                          "--links-json"]), 0)
            links = json.loads(stdout.getvalue())
            self.assertNotIn("outline_url", links)
            self.assertEqual(set(links["artifacts"]), {"json", "toml", "txt"})

    def test_text_report_has_no_removed_written_conf_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = self.make_config(root)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(gk.main(["--config", str(path), "--out-dir",
                                          str(root / "out")]), 0)
            self.assertNotIn("written_conf", stdout.getvalue())
            self.assertNotIn("outline_url", stdout.getvalue())

    def test_prune_removes_legacy_files_for_active_and_removed_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = self.make_config(root)
            out = root / "out"
            out.mkdir()
            legacy = ["active.conf", "active.yaml", "removed.conf", "removed.yaml"]
            for name in legacy:
                (out / name).write_text("stale", encoding="utf-8")
            (out / "index.html").write_text("keep", encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(gk.main(["--config", str(path), "--out-dir", str(out),
                                          "--prune", "--json-report"]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["pruned"], sorted(legacy))
            self.assertTrue((out / "index.html").exists())
            for name in legacy:
                self.assertFalse((out / name).exists())

    def test_removed_file_extension_cli_flag_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            root = Path(tmp)
            path = self.make_config(root)
            with self.assertRaises(SystemExit) as error:
                gk.main(["--config", str(path), "--out-dir", str(root / "out"),
                         "--dry-run", "--file-extension", ".conf"])
        self.assertEqual(error.exception.code, 2)


class MainTest(unittest.TestCase):
    def test_writes_three_files_for_a_user_with_both_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(run(out), 0)
            names = sorted(p.name for p in out.iterdir() if p.name.startswith("both"))
        self.assertEqual(names, ["both.json", "both.toml", "both.txt"])

    def test_ss_only_user_gets_no_json(self):
        # ...but still gets the outline-client config: its chain carries SS wires.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            names = sorted(p.name for p in out.iterdir() if p.name.startswith("ss-only"))
        self.assertEqual(names, ["ss-only.toml", "ss-only.txt"])

    def test_vless_only_user_gets_json_without_ss_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            names = sorted(p.name for p in out.iterdir() if p.name.startswith("vless-only"))
        self.assertEqual(names, ["vless-only.json", "vless-only.toml", "vless-only.txt"])

    def test_disabled_user_gets_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            names = [p.name for p in out.iterdir() if p.name.startswith("disabled")]
        self.assertEqual(names, [])

    def test_no_legacy_per_carrier_files_are_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            names = [p.name for p in out.iterdir()]
        self.assertFalse([n for n in names if "-vless-" in n or "-ss-" in n])

    def test_txt_content_matches_the_artifact_layer(self):
        import artifacts
        import config_model as cm

        server = cm.load(GOLDEN)
        user = next(u for u in server.users if u.name == "both")
        expected = "\n".join(artifacts.user_urls(user, server)) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            actual = (out / "both.txt").read_text(encoding="utf-8")
        self.assertEqual(actual, expected)

    def test_json_is_a_single_element_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            payload = json.loads((out / "both.json").read_text(encoding="utf-8"))
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["outbounds"][0]["tag"], "cloud1-xhttp-h3")

    def test_files_are_group_readable_not_world_readable_with_no_temp_left_behind(self):
        # The artifacts carry every user's password and vless_id, so they must
        # never be world-readable — only root and the serving group (www-data
        # on the node) may read them. 0640, pinned exactly regardless of umask,
        # and never even briefly wider through the temp file.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            self.assertEqual(os.stat(out / "both.toml").st_mode & 0o777, 0o640)
            self.assertFalse([p.name for p in out.iterdir() if p.name.startswith(".")])

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "keys"
            self.assertEqual(run(out, "--dry-run"), 0)
            self.assertFalse(out.exists())

    def test_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            first = (out / "both.txt").read_text(encoding="utf-8")
            run(out)
            self.assertEqual((out / "both.txt").read_text(encoding="utf-8"), first)


class GoldenCorpusTest(unittest.TestCase):
    """The whole produced set matches the golden corpus byte-for-byte.

    Every file the generator writes for the synthetic golden config is pinned
    in golden/expected — .conf, .json, .toml and .txt for each user. This is the
    regression anchor for the Python generator: a drift in any artifact fails
    here instead of reaching a client. Re-snapshot recipe: golden/README.md.
    """

    def setUp(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(run(out), 0)
            self.produced = {
                p.name: p.read_text(encoding="utf-8") for p in out.iterdir() if p.is_file()
            }
        self.golden = {
            p.name: p.read_text(encoding="utf-8") for p in GOLDEN_DIR.iterdir() if p.is_file()
        }

    def test_produces_exactly_the_golden_file_set(self):
        self.assertEqual(sorted(self.produced), sorted(self.golden))

    def test_every_artifact_matches_byte_for_byte(self):
        for name, content in self.golden.items():
            with self.subTest(artifact=name):
                self.assertEqual(self.produced[name], content)


class ServingGroupTest(unittest.TestCase):
    """0640 only serves if the group is the one nginx reads as.

    A file left root:root at 0640 is unreadable to the worker, so every
    artifact answers 403 the moment it is regenerated — a failure users
    discover before the run does.
    """

    def test_write_atomic_hands_the_file_to_the_serving_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "artifact.conf"
            calls = []
            with (
                unittest.mock.patch.object(gk, "serving_gid", return_value=4242),
                unittest.mock.patch.object(
                    gk.os, "fchown", side_effect=lambda fd, uid, gid: calls.append((uid, gid))
                ),
            ):
                gk.write_atomic(target, "body")
            self.assertEqual(calls, [(-1, 4242)])
            self.assertEqual(target.read_text(encoding="utf-8"), "body")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_missing_group_is_reported_not_silently_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "artifact.conf"
            gk._GROUP_FAILURES.clear()
            with unittest.mock.patch.object(gk, "serving_gid", return_value=None):
                gk.write_atomic(target, "body")
            self.assertIn("artifact.conf", gk._GROUP_FAILURES)
            gk._GROUP_FAILURES.clear()

    def test_unprivileged_chown_failure_still_writes_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "artifact.conf"
            gk._GROUP_FAILURES.clear()
            with (
                unittest.mock.patch.object(gk, "serving_gid", return_value=4242),
                unittest.mock.patch.object(gk.os, "fchown", side_effect=PermissionError),
            ):
                gk.write_atomic(target, "body")
            self.assertEqual(target.read_text(encoding="utf-8"), "body")
            self.assertIn("artifact.conf", gk._GROUP_FAILURES)
            gk._GROUP_FAILURES.clear()

    def test_serving_gid_is_none_when_the_group_does_not_exist(self):
        with unittest.mock.patch.object(gk.grp, "getgrnam", side_effect=KeyError):
            self.assertIsNone(gk.serving_gid())

    def test_run_warns_on_stderr_when_the_group_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            buffer = io.StringIO()
            gk._GROUP_FAILURES.clear()
            with (
                unittest.mock.patch.object(gk, "serving_gid", return_value=None),
                contextlib.redirect_stderr(buffer),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                run(out)
            gk._GROUP_FAILURES.clear()
        self.assertIn("403", buffer.getvalue())


class WsTomlArtifactTest(unittest.TestCase):
    def test_writes_the_outline_client_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(run(out), 0)
            written = (out / "both.toml").read_text(encoding="utf-8")
        self.assertIn("[[outline.uplinks]]", written)
        self.assertIn("[[outline.uplinks.fallbacks]]", written)

    def test_toml_is_not_world_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run(out)
            self.assertEqual(os.stat(out / "both.toml").st_mode & 0o777, 0o640)

    def test_report_carries_the_toml_path_and_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                run(out)
            report = buffer.getvalue()
        self.assertIn("written_toml:", report)
        self.assertIn("ws_url: https://keys.example.com/SECRET/both.toml", report)

    def test_report_warns_about_missing_server_switches(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                run(out)
            report = buffer.getvalue()
        # The golden config enables neither session_resumption nor cluster.
        self.assertIn("warning: carrier migration is inert", report)
        self.assertIn("warning: switching the active uplink will reset", report)

    def test_dry_run_writes_no_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "keys"
            run(out, "--dry-run")
            self.assertFalse(out.exists())


class OutDirResolutionTest(unittest.TestCase):
    """Where the artifacts land: the flag, else the config, else an error.

    There is no built-in default on purpose — the served directory's name is
    the only thing guarding the artifacts, so it stays in the node's
    config.toml and out of this repository.
    """

    def config_with_write_dir(self, tmp, write_dir):
        text = GOLDEN.read_text(encoding="utf-8").replace(
            "[access_keys]", f'[access_keys]\nwrite_dir = "{write_dir}"', 1
        )
        path = Path(tmp) / "config.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def test_missing_flag_and_missing_write_dir_is_an_error(self):
        with self.assertRaises(SystemExit) as raised:
            gk.main(["--config", str(GOLDEN), "--dry-run"])
        self.assertIn("write_dir", str(raised.exception))

    def test_write_dir_from_the_config_is_used_without_the_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "keys"
            config = self.config_with_write_dir(tmp, out)
            self.assertEqual(gk.main(["--config", str(config)]), 0)
            self.assertTrue((out / "both.toml").exists())

    def test_the_flag_wins_over_the_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            from_config = Path(tmp) / "from-config"
            from_flag = Path(tmp) / "from-flag"
            config = self.config_with_write_dir(tmp, from_config)
            gk.main(["--config", str(config), "--out-dir", str(from_flag)])
            self.assertTrue((from_flag / "both.toml").exists())
            self.assertFalse(from_config.exists())


class ReportTest(unittest.TestCase):
    def test_report_has_one_block_per_user(self):
        report = gk.render_report(
            [
                {
                    "user": "both",
                    "json": "/out/both.json",
                    "txt": "/out/both.txt",
                    "happ_url": "https://h/SECRET/both.json",
                }
            ]
        )
        self.assertEqual(
            report,
            "user: both\n"
            "written_json: /out/both.json\n"
            "written_txt: /out/both.txt\n"
            "happ_url: https://h/SECRET/both.json\n",
        )

    def test_report_carries_no_config_url(self):
        # Removed report fields must not reappear even in stale record input.
        report = gk.render_report(
            [{"user": "b", "txt": "/b.txt", "config_url": "https://h/b.conf",
              "outline_url": "ssconf://h/b.conf", "conf": "/b.conf"}]
        )
        self.assertNotIn("config_url", report)
        self.assertNotIn("outline_url", report)
        self.assertNotIn("written_conf", report)

    def test_absent_fields_are_omitted(self):
        report = gk.render_report([{"user": "v", "json": "/out/v.json", "txt": "/out/v.txt"}])
        self.assertEqual(report, "user: v\nwritten_json: /out/v.json\nwritten_txt: /out/v.txt\n")

    def test_report_from_the_real_config_carries_supported_urls(self):
        import artifacts
        import config_model as cm

        server = cm.load(GOLDEN)
        user = next(u for u in server.users if u.name == "both")
        report = gk.render_report(
            [
                {
                    "user": user.name,
                    "ws_url": artifacts.ws_url(user, server),
                    "happ_url": artifacts.happ_url(user, server),
                }
            ]
        )
        self.assertIn("ws_url: https://keys.example.com/SECRET/both.toml\n", report)
        self.assertIn("happ_url: https://keys.example.com/SECRET/both.json\n", report)

    def test_blocks_are_separated_by_a_blank_line(self):
        report = gk.render_report([{"user": "a", "txt": "/a.txt"}, {"user": "b", "txt": "/b.txt"}])
        self.assertEqual(report, "user: a\nwritten_txt: /a.txt\n\nuser: b\nwritten_txt: /b.txt\n")


class PruneAndJsonReportTest(unittest.TestCase):
    def _write_config(self, tmp: str, extra_ak: str = "", users_override: str | None = None) -> Path:
        base = GOLDEN.read_text(encoding="utf-8")
        if extra_ak:
            base = base.replace("[access_keys]\n", f"[access_keys]\n{extra_ak}\n", 1)
        if users_override is not None:
            idx = base.index("[[users]]")
            base = base[:idx] + users_override
        cfg = Path(tmp) / "config.toml"
        cfg.write_text(base, encoding="utf-8")
        return cfg

    def test_prune_removes_stale_artifacts_and_preserves_other_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.mkdir()
            (out / "removed.conf").write_text("stale", encoding="utf-8")
            (out / "removed.json").write_text("stale", encoding="utf-8")
            (out / "removed.toml").write_text("stale", encoding="utf-8")
            (out / "removed.txt").write_text("stale", encoding="utf-8")
            (out / "disabled.conf").write_text("stale", encoding="utf-8")
            (out / "index.html").write_text("keep", encoding="utf-8")
            (out / ".hidden.conf").write_text("keep", encoding="utf-8")
            sub = out / "subdir.json"
            sub.mkdir()
            sym = out / "sym.conf"
            sym.symlink_to(out / "index.html")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = run(out, "--prune", "--json-report")
            self.assertEqual(rc, 0)

            payload = json.loads(buf.getvalue())
            self.assertEqual(
                payload["pruned"],
                [
                    "disabled.conf",
                    "removed.conf",
                    "removed.json",
                    "removed.toml",
                    "removed.txt",
                ],
            )
            self.assertFalse((out / "removed.conf").exists())
            self.assertFalse((out / "disabled.conf").exists())
            self.assertTrue((out / "index.html").exists())
            self.assertTrue((out / ".hidden.conf").exists())
            self.assertTrue(sub.is_dir())
            self.assertTrue(sym.is_symlink())
            # Ensure no secrets leak in JSON report
            raw_json = buf.getvalue()
            self.assertNotIn("secret-pw", raw_json)
            for rec in payload["users"]:
                self.assertIn("txt_url", rec)
                self.assertIn("written", rec)

    def test_prune_dry_run_reports_candidates_without_deleting(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.mkdir()
            stale = out / "ghost.json"
            stale.write_text("stale", encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = run(out, "--prune", "--dry-run", "--json-report")
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["pruned"], ["ghost.json"])
            self.assertTrue(stale.exists())

    def test_prune_allows_zero_enabled_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(
                tmp,
                users_override='[[users]]\nid = "blocked"\npassword = "pw"\nenabled = false\n',
            )
            out = Path(tmp) / "out"
            out.mkdir()
            (out / "blocked.conf").write_text("old", encoding="utf-8")

            # Without --prune it still rejects empty active users
            with self.assertRaises(SystemExit):
                gk.main(["--config", str(cfg), "--out-dir", str(out)])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = gk.main(["--config", str(cfg), "--out-dir", str(out), "--prune", "--json-report"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["users"], [])
            self.assertEqual(payload["pruned"], ["blocked.conf"])
            self.assertFalse((out / "blocked.conf").exists())

    def test_node_priority_cli_wins_over_config_nodes_wins_over_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(
                tmp,
                extra_ak='nodes = ["relay-a.fleet.example", "relay-b.fleet.example"]',
            )
            out1 = Path(tmp) / "out1"
            buf1 = io.StringIO()
            with contextlib.redirect_stdout(buf1), contextlib.redirect_stderr(io.StringIO()):
                gk.main(["--config", str(cfg), "--out-dir", str(out1), "--json-report"])
            p1 = json.loads(buf1.getvalue())
            self.assertEqual(p1["nodes"], ["relay-a.fleet.example", "relay-b.fleet.example"])
            doc = json.loads((out1 / "both.json").read_text(encoding="utf-8"))
            self.assertEqual(doc[0]["outbounds"][0]["tag"], "relay-a-xhttp-h3")

            out2 = Path(tmp) / "out2"
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2), contextlib.redirect_stderr(io.StringIO()):
                gk.main(
                    [
                        "--config",
                        str(cfg),
                        "--out-dir",
                        str(out2),
                        "--node",
                        "exit-a.fleet.example",
                        "--json-report",
                    ]
                )
            p2 = json.loads(buf2.getvalue())
            self.assertEqual(p2["nodes"], ["exit-a.fleet.example"])

    def test_links_json_for_active_disabled_and_missing_user(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = gk.main(["--config", str(GOLDEN), "--user", "both", "--links-json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["user"], "both")
        self.assertTrue(payload["enabled"])
        self.assertNotIn("outline_url", payload)
        self.assertEqual(payload["happ_url"], "https://keys.example.com/SECRET/both.json")
        self.assertEqual(payload["ws_url"], "https://keys.example.com/SECRET/both.toml")
        self.assertEqual(payload["txt_url"], "https://keys.example.com/SECRET/both.txt")
        self.assertTrue(any(u.startswith("ss://") for u in payload["share_links"]))
        self.assertTrue(any(u.startswith("vless://") for u in payload["share_links"]))
        self.assertNotIn("conf", payload["artifacts"])
        self.assertIn("json", payload["artifacts"])
        self.assertIn("toml", payload["artifacts"])
        self.assertIn("txt", payload["artifacts"])

        # Disabled user -> exit 2
        err_disabled = io.StringIO()
        with contextlib.redirect_stderr(err_disabled):
            rc_dis = gk.main(["--config", str(GOLDEN), "--user", "disabled", "--links-json"])
        self.assertEqual(rc_dis, 2)
        self.assertIn("disabled", err_disabled.getvalue())

        # Missing user -> exit 3
        err_missing = io.StringIO()
        with contextlib.redirect_stderr(err_missing):
            rc_miss = gk.main(["--config", str(GOLDEN), "--user", "nonexistent", "--links-json"])
        self.assertEqual(rc_miss, 3)
        self.assertIn("not found", err_missing.getvalue())


class OwfGenerateKeysTest(unittest.TestCase):
    VALID_SECRET = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

    def _owf_config(self, tmp: str) -> Path:
        base = GOLDEN.read_text(encoding="utf-8")
        owf_section = f"""
[[endpoint]]
path = "/api/v1/sync"
kind = "owf"

[[users]]
id = "owf-only"
owf_secret = "{self.VALID_SECRET}"

[[users]]
id = "owf-plus"
password = "pw-plus"
vless_id = "33333333-3333-4333-8333-333333333333"
owf_secret = "{self.VALID_SECRET}"
"""
        cfg = Path(tmp) / "config.toml"
        cfg.write_text(base + owf_section, encoding="utf-8")
        return cfg

    def test_links_json_for_owf_only_and_owf_plus_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._owf_config(tmp)

            buf_only = io.StringIO()
            with contextlib.redirect_stdout(buf_only):
                rc = gk.main(["--config", str(cfg), "--user", "owf-only", "--links-json"])
            self.assertEqual(rc, 0)
            p_only = json.loads(buf_only.getvalue())
            self.assertIsNone(p_only["happ_url"])
            self.assertNotIn("outline_url", p_only)
            self.assertEqual(p_only["ws_url"], "https://keys.example.com/SECRET/owf-only.toml")
            self.assertEqual(p_only["txt_url"], "https://keys.example.com/SECRET/owf-only.txt")
            self.assertEqual(len(p_only["share_links"]), 1)
            self.assertTrue(p_only["share_links"][0].startswith("owf://"))
            self.assertNotIn("json", p_only["artifacts"])
            self.assertNotIn("conf", p_only["artifacts"])
            self.assertIn("toml", p_only["artifacts"])
            self.assertIn("txt", p_only["artifacts"])

            buf_plus = io.StringIO()
            with contextlib.redirect_stdout(buf_plus):
                rc2 = gk.main(["--config", str(cfg), "--user", "owf-plus", "--links-json"])
            self.assertEqual(rc2, 0)
            p_plus = json.loads(buf_plus.getvalue())
            self.assertTrue(any(u.startswith("owf://") for u in p_plus["share_links"]))
            self.assertTrue(any(u.startswith("vless://") for u in p_plus["share_links"]))
            self.assertTrue(any(u.startswith("ss://") for u in p_plus["share_links"]))
            self.assertFalse(any("type=ws" in u for u in p_plus["share_links"]))
            self.assertIn("json", p_plus["artifacts"])
            self.assertNotIn("conf", p_plus["artifacts"])

            out = Path(tmp) / "out"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc3 = gk.main(["--config", str(cfg), "--out-dir", str(out)])
            self.assertEqual(rc3, 0)
            self.assertFalse((out / "owf-only.json").exists())
            self.assertNotIn("type=ws", (out / "owf-plus.toml").read_text(encoding="utf-8"))
            self.assertNotIn("type=ws", (out / "owf-plus.txt").read_text(encoding="utf-8"))
            json_text = (out / "owf-plus.json").read_text(encoding="utf-8")
            self.assertNotIn('"network": "ws"', json_text)
            self.assertIn("xhttp-h1", json_text)
            self.assertIn("packet-up", json_text)
            self.assertFalse((out / "owf-plus.conf").exists())
            self.assertFalse((out / "owf-only.conf").exists())
            self.assertTrue((out / "owf-only.toml").exists())
            self.assertTrue((out / "owf-only.txt").exists())

    def test_plain_ws_scheme_rejects_non_loopback_nodes_for_owf(self):
        import config_model as cm

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "plain-owf.toml"
            cfg.write_text(
                f"""
[access_keys]
public_host = "127.0.0.1"
public_scheme = "ws"

[[endpoint]]
path = "/api/v1/sync"
kind = "owf"

[[users]]
id = "owf-only"
owf_secret = "{self.VALID_SECRET}"
""",
                encoding="utf-8",
            )
            server = cm.load(cfg)
            with self.assertRaises(SystemExit):
                gk.resolve_nodes(None, server)
            with self.assertRaises(SystemExit):
                gk.resolve_nodes(("cloud1.example.com",), server)
            self.assertEqual(gk.resolve_nodes(("127.0.0.1",), server), ("127.0.0.1",))


if __name__ == "__main__":
    unittest.main()
