"""On-demand localhost HTTP server with automatic idle/window-close shutdown."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import select
import socket
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .actions import handle_action
from .live import get_fastfetch_profile, get_live_metrics
from .scanner import HISTORY_FILE, get_latest_or_scan, run_full_scan
from .theme import get_theme_info, get_theme_mtime

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
MAX_POST_BYTES = 1024 * 1024


def _current_code_mtime() -> int:
    try:
        return max(p.stat().st_mtime_ns for p in Path(__file__).resolve().parent.glob("*.py"))
    except OSError:
        return 0


_BOOT_CODE_MTIME = _current_code_mtime()


class PulseHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server with fast socket reuse and daemon worker threads."""

    allow_reuse_address = True
    daemon_threads = True


def _load_history(limit: int = 20) -> list[dict[str, Any]]:
    """Read the most recent health score entries from history.jsonl."""
    history: list[dict[str, Any]] = []
    if HISTORY_FILE.is_file():
        for line in HISTORY_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]:
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    history.append(item)
            except Exception:
                pass
    return history


def create_server(host: str = "127.0.0.1", port: int = 18420) -> PulseHTTPServer:
    """Create a configured PulseHTTPServer bound to the given host and port."""
    return PulseHTTPServer((host, port), PulseRequestHandler)


class ServerState:
    """Track client heartbeat and active scan state for clean auto-shutdown."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.start_time = time.monotonic()
        self.last_heartbeat = time.monotonic()
        self.client_connected = False
        self.active_requests = 0
        self.sse_clients = 0
        self.sse_ever_connected = False
        self.shutdown_requested_at: float | None = None

    def record_heartbeat(self) -> None:
        with self.lock:
            self.client_connected = True
            self.last_heartbeat = time.monotonic()
            self.shutdown_requested_at = None

    def request_shutdown(self) -> None:
        with self.lock:
            self.shutdown_requested_at = time.monotonic()

    def begin_work(self) -> None:
        with self.lock:
            self.active_requests += 1
            self.last_heartbeat = time.monotonic()

    def end_work(self) -> None:
        with self.lock:
            self.active_requests = max(0, self.active_requests - 1)
            self.last_heartbeat = time.monotonic()

    def begin_sse(self) -> None:
        with self.lock:
            self.client_connected = True
            self.sse_ever_connected = True
            self.sse_clients += 1
            self.last_heartbeat = time.monotonic()
            self.shutdown_requested_at = None

    def end_sse(self) -> None:
        with self.lock:
            self.sse_clients = max(0, self.sse_clients - 1)
            self.last_heartbeat = time.monotonic()


STATE = ServerState()


class PulseRequestHandler(BaseHTTPRequestHandler):
    """Serve static assets and JSON API endpoints on 127.0.0.1."""

    def log_message(self, format: str, *args: Any) -> None:
        # Silence per-request stdout noise
        return

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _serve_static(self, rel_path: str) -> None:
        if not rel_path or rel_path == "/":
            rel_path = "index.html"
        static_root = STATIC_DIR.resolve()
        target = (static_root / rel_path.lstrip("/")).resolve()
        if not target.is_relative_to(static_root) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return

        mime, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/events":
            STATE.begin_sse()
            try:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    # Poll socket readiness every 0.25s so client disconnects are detected immediately
                    for _ in range(8):
                        readable, _, _ = select.select([self.connection], [], [], 0.25)
                        if readable:
                            try:
                                peek = self.connection.recv(1, socket.MSG_PEEK)
                                if not peek:
                                    return
                            except OSError:
                                return
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    STATE.record_heartbeat()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                STATE.end_sse()
            return

        if path == "/api/heartbeat":
            STATE.record_heartbeat()
            self._send_json(
                {
                    "ok": True,
                    "pid": os.getpid(),
                    "code_mtime": _BOOT_CODE_MTIME,
                    "theme_mtime": get_theme_mtime(),
                }
            )
            return

        if path == "/api/theme":
            STATE.record_heartbeat()
            self._send_json(get_theme_info())
            return

        if path == "/api/live":
            STATE.record_heartbeat()
            qs = parse_qs(parsed.query)
            sort_by = qs.get("sort", ["cpu"])[0]
            sort_dir = qs.get("dir", ["desc"])[0]
            self._send_json(get_live_metrics(sort_by=sort_by, sort_dir=sort_dir))
            return

        if path == "/api/report":
            STATE.record_heartbeat()
            STATE.begin_work()
            try:
                report = get_latest_or_scan()
                self._send_json(
                    {
                        "theme": get_theme_info(),
                        "fastfetch": get_fastfetch_profile(),
                        "report": report,
                        "history": _load_history(20),
                    }
                )
            finally:
                STATE.end_work()
            return

        STATE.record_heartbeat()
        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/heartbeat":
            STATE.record_heartbeat()
            self._send_json(
                {
                    "ok": True,
                    "pid": os.getpid(),
                    "code_mtime": _BOOT_CODE_MTIME,
                    "theme_mtime": get_theme_mtime(),
                }
            )
            return

        if path == "/api/shutdown":
            STATE.request_shutdown()
            self._send_json({"ok": True})
            return

        raw_len = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw_len)
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return
        if length < 0 or length > MAX_POST_BYTES:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            payload = {}

        if path == "/api/scan":
            STATE.record_heartbeat()
            STATE.begin_work()
            try:
                report = run_full_scan()
                self._send_json(
                    {
                        "ok": True,
                        "report": report,
                        "history": _load_history(20),
                        "theme": get_theme_info(),
                        "fastfetch": get_fastfetch_profile(force_refresh=True),
                    }
                )
            finally:
                STATE.end_work()
            return

        if path == "/api/action":
            STATE.record_heartbeat()
            STATE.begin_work()
            try:
                action_name = str(payload.get("action", ""))
                result = handle_action(action_name, payload)
                self._send_json(result)
            finally:
                STATE.end_work()
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Unknown endpoint")


def _watchdog_loop(server: ThreadingHTTPServer) -> None:
    """Shut down the server automatically when the dashboard window closes."""
    while True:
        time.sleep(1.0)
        now = time.monotonic()
        with STATE.lock:
            if STATE.active_requests > 0:
                continue
            # While any SSE stream is actively open (including a second tab), keep serving
            if STATE.sse_clients > 0:
                continue
            # If window explicitly sent pagehide beacon, allow 1.5s grace for page reload
            if (
                STATE.shutdown_requested_at is not None
                and (now - STATE.shutdown_requested_at) > 1.5
            ):
                break
            # If SSE was connected and all SSE streams closed for > 3s, exit
            if STATE.sse_ever_connected and (now - STATE.last_heartbeat) > 3.0:
                break
            # Fallback if SSE wasn't used (180s survives Chromium's 60s background timer throttling)
            if STATE.client_connected and (now - STATE.last_heartbeat) > 180.0:
                break
            # If never connected within 25s of launch, exit
            if not STATE.client_connected and (now - STATE.start_time) > 25.0:
                break

    server.shutdown()


def main() -> None:
    parser = argparse.ArgumentParser(description="Omarchy Pulse on-demand server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (strictly localhost)")
    parser.add_argument("--port", type=int, default=18420, help="Bind port")
    parser.add_argument(
        "--no-watchdog",
        action="store_true",
        help="Disable auto-exit watchdog (for testing)",
    )
    args = parser.parse_args()

    server = create_server(args.host, args.port)

    if not args.no_watchdog:
        t = threading.Thread(target=_watchdog_loop, args=(server,), daemon=True)
        t.start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
