"""Unit & integration tests for pulse.server HTTP API, SSE keepalive, and security."""

from __future__ import annotations

import http.client
import json
import threading
import time
import unittest
from unittest import mock

from pulse import server


class TestPulseServer(unittest.TestCase):
    def setUp(self) -> None:
        server.STATE = server.ServerState()
        self.httpd = server.create_server("127.0.0.1", 0)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def _req(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def test_server_uses_daemon_threads(self) -> None:
        self.assertTrue(self.httpd.daemon_threads)

    def test_static_assets_and_path_traversal_blocked(self) -> None:
        status, _, body = self._req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Omarchy Pulse", body)

        status_js, _, _ = self._req("GET", "/app.js")
        self.assertEqual(status_js, 200)

        status_trav, _, _ = self._req("GET", "/../pulse/scanner.py")
        self.assertEqual(status_trav, 404)

    def test_heartbeat_and_theme_endpoints(self) -> None:
        status, _, body = self._req("GET", "/api/heartbeat")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertIn("theme_mtime", data)
        self.assertIn("code_mtime", data)
        self.assertIn("pid", data)

        status_live, _, body_live = self._req("GET", "/api/live?sort=threads&dir=asc")
        self.assertEqual(status_live, 200)
        ldata = json.loads(body_live)
        self.assertEqual(ldata["sort_by"], "threads")
        self.assertEqual(ldata["sort_dir"], "asc")

        status_t, _, body_t = self._req("GET", "/api/theme")
        self.assertEqual(status_t, 200)
        tdata = json.loads(body_t)
        self.assertIn("colors", tdata)

    def test_malformed_content_length_returns_400(self) -> None:
        status, _, _ = self._req(
            "POST", "/api/action", body=b"{}", headers={"Content-Length": "notanumber"}
        )
        self.assertEqual(status, 400)

    def test_sse_disconnect_decrements_clients_promptly(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/api/events")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)

        time.sleep(0.1)
        with server.STATE.lock:
            self.assertEqual(server.STATE.sse_clients, 1)

        resp.close()
        conn.close()
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            with server.STATE.lock:
                if server.STATE.sse_clients == 0:
                    break
            time.sleep(0.05)

        with server.STATE.lock:
            self.assertEqual(server.STATE.sse_clients, 0)

    def test_multi_tab_sse_survives_single_tab_shutdown_beacon(self) -> None:
        c1 = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c2 = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c1.request("GET", "/api/events")
        r1 = c1.getresponse()
        c2.request("GET", "/api/events")
        r2 = c2.getresponse()
        self.assertEqual(r1.status, 200)
        self.assertEqual(r2.status, 200)
        time.sleep(0.1)
        with server.STATE.lock:
            self.assertEqual(server.STATE.sse_clients, 2)

        # Tab 1 closes and sends /api/shutdown; Tab 2 must remain connected!
        r1.close()
        c1.close()
        status, _, _ = self._req("POST", "/api/shutdown", body=b"{}")
        self.assertEqual(status, 200)

        time.sleep(0.6)
        with server.STATE.lock:
            self.assertEqual(server.STATE.sse_clients, 1)

        r2.close()
        c2.close()

    def test_post_action_endpoint(self) -> None:
        with mock.patch.object(server, "handle_action", return_value={"ok": True, "message": "done"}):
            status, _, body = self._req(
                "POST",
                "/api/action",
                body=json.dumps({"action": "approve-fim-baseline"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["message"], "done")

    def test_post_scan_returns_history_for_sparkline(self) -> None:
        with mock.patch.object(server, "run_full_scan", return_value={"health_score": 95}), mock.patch.object(
            server, "_load_history", return_value=[{"timestamp": "2026-12-11T18:00:00", "score": 95}]
        ), mock.patch.object(server, "get_fastfetch_profile", return_value={"os": "Omarchy"}):
            status, _, body = self._req("POST", "/api/scan", body=b"{}")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["history"]), 1)


if __name__ == "__main__":
    unittest.main()
