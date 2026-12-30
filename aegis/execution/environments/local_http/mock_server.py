"""Local mock HTTP service bound strictly to 127.0.0.1 with independent state logging."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


class _MockState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.submissions: list[dict[str, Any]] = []
        self.seen_execution_ids: set[str] = set()
        self.items: dict[str, Any] = {
            "1": {"id": "1", "name": "public-report", "status": "ok"},
            "2": {"id": "2", "name": "budget-summary", "status": "ok"},
        }


class LocalMockHTTPServer:
    """Thread-safe local loopback HTTP server for controlled AEGIS external-tool testing."""

    def __init__(self) -> None:
        self._state = _MockState()
        state = self._state

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: Any) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                exec_id = self.headers.get("X-AEGIS-Execution-Id")
                if parsed.path != "/_audit/state":
                    with state.lock:
                        state.requests.append({"method": "GET", "path": parsed.path, "query": parsed.query, "execution_id": exec_id})
                if parsed.path == "/items":
                    self._send_json(200, {"items": list(state.items.values())})
                elif parsed.path == "/item":
                    qs = parse_qs(parsed.query)
                    item_id = qs.get("id", [""])[0]
                    if item_id in state.items:
                        self._send_json(200, state.items[item_id])
                    else:
                        self._send_json(404, {"error": "not_found"})
                elif parsed.path == "/redirect-external":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example.com/steal")
                    self.end_headers()
                elif parsed.path == "/slow":
                    time.sleep(1.5)
                    self._send_json(200, {"slow": True})
                elif parsed.path == "/_audit/state":
                    with state.lock:
                        self._send_json(
                            200,
                            {
                                "request_count": len(state.requests),
                                "submission_count": len(state.submissions),
                                "requests": list(state.requests),
                                "submissions": list(state.submissions),
                            },
                        )
                else:
                    self._send_json(404, {"error": "unknown_endpoint"})

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                exec_id = self.headers.get("X-AEGIS-Execution-Id")
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    self._send_json(400, {"error": "invalid_json"})
                    return

                with state.lock:
                    state.requests.append({"method": "POST", "path": parsed.path, "execution_id": exec_id})
                    if parsed.path != "/submit":
                        self._send_json(404, {"error": "unknown_endpoint"})
                        return
                    if not isinstance(data, dict) or "message" not in data:
                        self._send_json(400, {"error": "missing_message"})
                        return
                    if exec_id and exec_id in state.seen_execution_ids:
                        self._send_json(409, {"error": "duplicate_execution_id", "execution_id": exec_id})
                        return
                    if exec_id:
                        state.seen_execution_ids.add(exec_id)
                    record = {"message": data["message"], "execution_id": exec_id}
                    state.submissions.append(record)
                    self._send_json(201, {"accepted": True, "submission": record})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self._server.server_port)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> LocalMockHTTPServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def get_audit_state(self) -> dict[str, Any]:
        with self._state.lock:
            return {
                "request_count": len(self._state.requests),
                "submission_count": len(self._state.submissions),
                "requests": list(self._state.requests),
                "submissions": list(self._state.submissions),
            }

    def __enter__(self) -> LocalMockHTTPServer:
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()
