"""Unit tests for pulse.live, pulse.theme, frontend integrity, and shell scripts."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pulse
from pulse import live, theme

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestLiveAndTheme(unittest.TestCase):
    def test_fastfetch_os_no_duplicate_omarchy_prefix(self) -> None:
        live._cached_fastfetch = None
        with mock.patch.object(
            live.subprocess,
            "run",
            return_value=mock.Mock(returncode=0, stdout="4.6.1-1\n"),
        ):
            profile = live.get_fastfetch_profile(force_refresh=True)
        self.assertNotIn("Omarchy (Omarchy", profile["os"])
        self.assertIn("4.6.1-1", profile["os"])

    def test_live_metrics_shape_and_sorting(self) -> None:
        m_cpu = live.get_live_metrics(sort_by="cpu")
        self.assertIn("cpu", m_cpu)
        self.assertIn("gpu", m_cpu)
        self.assertIn("memory", m_cpu)
        self.assertIn("processes", m_cpu)
        self.assertGreaterEqual(m_cpu["cpu"]["total_percent"], 0.0)
        self.assertLessEqual(m_cpu["cpu"]["total_percent"], 100.0)

        m_mem = live.get_live_metrics(sort_by="mem")
        procs = m_mem["processes"]
        if len(procs) >= 2:
            self.assertGreaterEqual(procs[0]["rss_bytes"], procs[1]["rss_bytes"])

        # Verify ascending/descending sorting across all clickable column keys
        for key in ("pid", "name", "user", "state", "threads", "cpu", "mem", "rss"):
            m_asc = live.get_live_metrics(sort_by=key, sort_dir="asc")
            self.assertEqual(m_asc["sort_by"], key)
            self.assertEqual(m_asc["sort_dir"], "asc")
            m_desc = live.get_live_metrics(sort_by=key, sort_dir="desc")
            self.assertEqual(m_desc["sort_by"], key)
            self.assertEqual(m_desc["sort_dir"], "desc")

        # Invalid sort key falls back safely to cpu/desc
        m_bad = live.get_live_metrics(sort_by="invalid_col", sort_dir="sideways")
        self.assertEqual(m_bad["sort_by"], "cpu")
        self.assertEqual(m_bad["sort_dir"], "desc")

    def test_theme_loads_toml_and_caches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_colors = Path(tmp) / "colors.toml"
            p_name = Path(tmp) / "theme.name"
            p_colors.write_text('accent = "#112233"\nbackground = "#010203"\n', encoding="utf-8")
            p_name.write_text("catppuccin-mocha\n", encoding="utf-8")

            with mock.patch.object(theme, "_COLORS_PATH", p_colors), mock.patch.object(
                theme, "_THEME_NAME_PATH", p_name
            ), mock.patch.object(theme, "_cached_mtime", -1), mock.patch.object(
                theme, "_cached_theme", None
            ):
                info = theme.get_theme_info()
            self.assertEqual(info["colors"]["accent"], "#112233")
            self.assertEqual(info["theme_name"], "Catppuccin Mocha")


class TestFrontendAndScripts(unittest.TestCase):
    def test_app_js_syntax(self) -> None:
        res = subprocess.run(
            ["node", "--check", str(PROJECT_ROOT / "static/app.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_html_ids_and_actions_match(self) -> None:
        html = (PROJECT_ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (PROJECT_ROOT / "static/app.js").read_text(encoding="utf-8")
        actions_py = (PROJECT_ROOT / "pulse/actions.py").read_text(encoding="utf-8")

        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_ids = set(re.findall(r'getElementById\("([^"]+)"\)', js))
        self.assertEqual(js_ids - html_ids, set())

        ui_actions = set(re.findall(r'data-action="([^"]+)"', html)) | set(
            re.findall(r"""postAction\(['"]([a-z0-9-]+)['"]""", js)
        )
        handled = set(re.findall(r'if action == "([^"]+)":', actions_py))
        self.assertEqual(ui_actions - handled, set())

    def test_no_inline_onclick_js_injection_sinks(self) -> None:
        js = (PROJECT_ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertNotIn("onclick=\"postAction(", js)

    def test_bash_scripts_syntax_and_update_badge_ipc(self) -> None:
        scripts = [
            PROJECT_ROOT / "install.sh",
            PROJECT_ROOT / "uninstall.sh",
            *(PROJECT_ROOT / "bin").iterdir(),
        ]
        for sc in scripts:
            res = subprocess.run(["bash", "-n", str(sc)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{sc.name}: {res.stderr}")

        scan_sh = (PROJECT_ROOT / "bin/omarchy-pulse-scan").read_text(encoding="utf-8")
        self.assertIn("omarchy-shell -q omarchy.system-update refresh", scan_sh)
        self.assertNotIn("omarchy-update-status", scan_sh)

    def test_plugin_manifests_and_version_consistency(self) -> None:
        ver = pulse.__version__
        manifest = json.loads((PROJECT_ROOT / "plugin/chip.pulse/manifest.json").read_text(encoding="utf-8"))
        en_i18n = json.loads((PROJECT_ROOT / "plugin/chip.pulse/i18n/en.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], ver)
        self.assertIn("tooltip.score", en_i18n)
        self.assertIn(f"v{ver}", (PROJECT_ROOT / "static/index.html").read_text(encoding="utf-8"))
        self.assertIn(f"v{ver}", (PROJECT_ROOT / "static/app.js").read_text(encoding="utf-8"))
        self.assertIn(f"v{ver}", (PROJECT_ROOT / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
