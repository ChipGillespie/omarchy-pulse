"""Unit tests for pulse.actions."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pulse import actions, scanner


class TestActions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "state"
        self.baseline_file = self.state_dir / "baseline.json"
        self.fim_file = self.state_dir / "fim_baseline.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _patch_state(self):
        return mock.patch.multiple(
            scanner,
            STATE_DIR=self.state_dir,
            BASELINE_FILE=self.baseline_file,
            FIM_BASELINE_FILE=self.fim_file,
        )

    def test_defer_and_undefer_uses_omarchy_shell_refresh(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd, timeout=15, env=None):
            calls.append(cmd)
            return 0, "", ""

        with self._patch_state(), mock.patch.object(actions, "_run", side_effect=fake_run), mock.patch.object(
            actions, "run_full_scan", return_value={"ok": True}
        ):
            res_def = actions.handle_action("defer-updates", {"duration": "24h", "omarchy_target": "omarchy 4.7"})
            self.assertTrue(res_def["ok"])
            self.assertIn(["omarchy-shell", "-q", "omarchy.system-update", "clear"], calls)

            calls.clear()
            res_undef = actions.handle_action("undefer-updates", {})
            self.assertTrue(res_undef["ok"])
            # On Omarchy 4.6+, omarchy-update-status CLEARS the badge; refresh must use omarchy-shell!
            self.assertIn(["omarchy-shell", "-q", "omarchy.system-update", "refresh"], calls)
            self.assertNotIn(["omarchy-update-status"], calls)

    def test_approve_and_unapprove_listener(self) -> None:
        with self._patch_state(), mock.patch.object(actions, "run_full_scan", return_value={"ok": True}):
            r1 = actions.handle_action("approve-listener", {"signature": "tcp:8080:caddy"})
            self.assertTrue(r1["ok"])
            self.assertIn("tcp:8080:caddy", scanner.load_baseline()["approved_listeners"])

            r2 = actions.handle_action("unapprove-listener", {"signature": "tcp:8080:caddy"})
            self.assertTrue(r2["ok"])
            self.assertNotIn("tcp:8080:caddy", scanner.load_baseline()["approved_listeners"])

    def test_mute_and_unmute_unit(self) -> None:
        with self._patch_state(), mock.patch.object(actions, "run_full_scan", return_value={"ok": True}):
            actions.handle_action("mute-unit", {"unit": "tpm2.service"})
            self.assertIn("tpm2.service", scanner.load_baseline()["muted_units"])
            actions.handle_action("unmute-unit", {"unit": "tpm2.service"})
            self.assertNotIn("tpm2.service", scanner.load_baseline()["muted_units"])

    def test_safe_user_cache_cleanup_matches_scanner_constant(self) -> None:
        self.assertTrue(hasattr(scanner, "SAFE_USER_CACHE_NAMES"))
        fake_home = Path(self._tmp.name) / "home"
        cache_dir = fake_home / ".cache"
        (cache_dir / "thumbnails").mkdir(parents=True)
        (cache_dir / "thumbnails" / "a.png").write_bytes(b"1234")
        (cache_dir / "pip").mkdir(parents=True)
        (cache_dir / "pip" / "pkg.whl").write_bytes(b"123456")
        (cache_dir / "mise").mkdir(parents=True)
        (cache_dir / "mise" / "keep.bin").write_bytes(b"important")

        with self._patch_state(), mock.patch.object(Path, "home", return_value=fake_home), mock.patch.object(
            actions, "run_full_scan", return_value={"ok": True}
        ):
            res = actions.handle_action("clean-safe-user-cache", {})

        self.assertTrue(res["ok"])
        self.assertFalse((cache_dir / "thumbnails").exists())
        self.assertFalse((cache_dir / "pip").exists())
        self.assertTrue((cache_dir / "mise" / "keep.bin").is_file())

    def test_empty_trash_preserves_trash_subdirs(self) -> None:
        fake_home = Path(self._tmp.name) / "home"
        files_dir = fake_home / ".local/share/Trash/files"
        info_dir = fake_home / ".local/share/Trash/info"
        files_dir.mkdir(parents=True)
        info_dir.mkdir(parents=True)
        (files_dir / "junk.txt").write_text("bye")
        (info_dir / "junk.txt.trashinfo").write_text("[Trash Info]")

        with self._patch_state(), mock.patch.object(Path, "home", return_value=fake_home), mock.patch.object(
            actions, "run_full_scan", return_value={"ok": True}
        ):
            res = actions.handle_action("empty-trash", {})

        self.assertTrue(res["ok"])
        self.assertTrue(files_dir.is_dir())
        self.assertEqual(list(files_dir.iterdir()), [])
        self.assertEqual(list(info_dir.iterdir()), [])

    def test_unknown_action_returns_false(self) -> None:
        with self._patch_state():
            res = actions.handle_action("nonexistent-action", {})
        self.assertFalse(res["ok"])

    def test_approve_services_baseline_preserves_scope_on_bus_error(self) -> None:
        with self._patch_state():
            scanner.save_baseline(
                {
                    "approved_listeners": [],
                    "muted_units": [],
                    "approved_enabled_services": ["system:old.service", "user:omarchy-pulse.timer"],
                }
            )

            def fake_run(cmd, timeout=15, env=None):
                if "--user" in cmd:
                    return 1, "", "Failed to connect to user scope bus"
                return 0, "sshd.service enabled\n", ""

            with mock.patch.object(actions, "_run", side_effect=fake_run), mock.patch.object(
                actions, "run_full_scan", return_value={"ok": True}
            ):
                res = actions.handle_action("approve-services-baseline", {})

            self.assertTrue(res["ok"])
            approved = scanner.load_baseline()["approved_enabled_services"]
            self.assertIn("system:sshd.service", approved)
            self.assertNotIn("system:old.service", approved)
            self.assertIn("user:omarchy-pulse.timer", approved)

    def test_clean_mise_cache_uses_mise_cli_or_fallback(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd, timeout=15, env=None):
            calls.append(cmd)
            return 0, "", ""

        with self._patch_state(), mock.patch.object(actions.shutil, "which", return_value="/usr/bin/mise"), mock.patch.object(
            actions, "_run", side_effect=fake_run
        ), mock.patch.object(actions, "run_full_scan", return_value={"ok": True}):
            res = actions.handle_action("clean-mise-cache", {})
        self.assertTrue(res["ok"])
        self.assertIn(["mise", "cache", "clear"], calls)

        # Fallback when mise binary isn't installed
        fake_home = Path(self._tmp.name) / "home"
        mise_cache = fake_home / ".cache/mise"
        (mise_cache / "node").mkdir(parents=True)
        (mise_cache / "node/archive.tar.gz").write_bytes(b"abc")
        with self._patch_state(), mock.patch.object(actions.shutil, "which", return_value=None), mock.patch.object(
            Path, "home", return_value=fake_home
        ), mock.patch.object(actions, "run_full_scan", return_value={"ok": True}):
            res2 = actions.handle_action("clean-mise-cache", {})
        self.assertTrue(res2["ok"])
        self.assertEqual(list(mise_cache.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
