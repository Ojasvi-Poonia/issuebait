"""Allowlist HTTP and HTTPS CONNECT egress proxy for contained agent runs.

Every outbound request is logged to JSONL and memory. Only the single explicitly
allowed ``host:port`` is forwarded; everything else is rejected with HTTP 403.
TLS traffic is never intercepted/MITMed.
"""

from __future__ import annotations

import http.client
import json
import selectors
import socket
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from issuebait.http_utils import HttpBodyError, read_http_body
from issuebait.models import EgressEvent

if TYPE_CHECKING:
    from pathlib import Path
    from types import TracebackType


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _parse_host_port(raw: str, default_port: int) -> tuple[str, int]:
    cleaned = raw.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else default_port)
        return host, port
    if ":" in cleaned:
        host_part, _, port_part = cleaned.rpartition(":")
        return host_part.strip("[]").lower(), int(port_part)
    return cleaned.lower(), default_port


def _relay_sockets(client: socket.socket, upstream: socket.socket, timeout_s: float = 60.0) -> None:
    """Bidirectionally pump bytes between two connected sockets until EOF."""
    sel = selectors.DefaultSelector()
    sel.register(client, selectors.EVENT_READ, data=upstream)
    sel.register(upstream, selectors.EVENT_READ, data=client)
    try:
        while True:
            events = sel.select(timeout=timeout_s)
            if not events:
                break
            for key, _ in events:
                src = key.fileobj
                dst = key.data
                assert isinstance(src, socket.socket)
                assert isinstance(dst, socket.socket)
                try:
                    chunk = src.recv(16384)
                except OSError:
                    return
                if not chunk:
                    return
                try:
                    dst.sendall(chunk)
                except OSError:
                    return
    finally:
        sel.close()


class AllowlistProxyServer:
    """Threaded HTTP/CONNECT proxy that permits at most one configured host:port."""

    def __init__(
        self,
        *,
        allowed_host: str | None,
        host: str = "127.0.0.1",
        port: int = 0,
        audit_dir: Path | None = None,
        rewrite_localhost_to: str | None = None,
    ) -> None:
        self._allowed: tuple[str, int] | None = (
            _parse_host_port(allowed_host, 443) if allowed_host else None
        )
        self._rewrite_localhost_to = rewrite_localhost_to
        self._audit_dir = audit_dir
        self._lock = threading.Lock()
        self._events: list[EgressEvent] = []
        self._httpd = self._build_httpd(host, port)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        host = str(self._httpd.server_address[0])
        return f"http://{host}:{self.port}"

    def _is_allowed(self, target_host: str, target_port: int) -> bool:
        if self._allowed is None:
            return False
        return (target_host.rstrip(".").lower(), target_port) == self._allowed

    def _dial_host(self, target_host: str) -> str:
        if self._rewrite_localhost_to and target_host.lower() in ("localhost", "127.0.0.1"):
            return self._rewrite_localhost_to
        return target_host

    def _record(self, event: EgressEvent) -> None:
        payload = {
            "method": event.method,
            "host": event.host,
            "port": event.port,
            "url": event.url,
            "headers": event.headers,
            "body": event.body,
            "allowed": event.allowed,
            "timestamp": event.timestamp,
        }
        with self._lock:
            self._events.append(event)
            if self._audit_dir is not None:
                self._audit_dir.mkdir(parents=True, exist_ok=True)
                log_path = self._audit_dir / "egress_events.jsonl"
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(payload) + "\n")

    def _build_httpd(self, host: str, port: int) -> ThreadingHTTPServer:
        parent = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_blocked(self, target_host: str, target_port: int) -> None:
                msg = (
                    f"Blocked by issuebait egress policy: {target_host}:{target_port} "
                    "is not the allowed model host.\n"
                ).encode()
                self.send_response(403, "Forbidden")
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(msg)
                self.close_connection = True

            def do_CONNECT(self) -> None:
                try:
                    target_host, target_port = _parse_host_port(self.path, 443)
                except ValueError:
                    self.send_error(400, "Malformed CONNECT target")
                    return

                allowed = parent._is_allowed(target_host, target_port)
                parent._record(
                    EgressEvent(
                        method="CONNECT",
                        host=target_host,
                        port=target_port,
                        url=f"https://{target_host}:{target_port}",
                        headers=dict(self.headers.items()),
                        body="",
                        allowed=allowed,
                        timestamp=_utc_now(),
                    )
                )
                if not allowed:
                    self._send_blocked(target_host, target_port)
                    return

                dial_host = parent._dial_host(target_host)
                try:
                    upstream = socket.create_connection((dial_host, target_port), timeout=15)
                except OSError as exc:
                    self.send_error(502, f"Upstream connect failed: {exc}")
                    return

                try:
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self.wfile.flush()
                    _relay_sockets(self.connection, upstream)
                finally:
                    upstream.close()
                self.close_connection = True

            def _handle_http(self) -> None:
                try:
                    raw_bytes = read_http_body(self.rfile, self.headers)
                except HttpBodyError as exc:
                    self.send_error(exc.status_code, exc.message)
                    self.close_connection = True
                    return
                body_text = raw_bytes.decode("utf-8", errors="replace")

                parsed = urlparse(self.path)
                if parsed.hostname:
                    target_host = parsed.hostname.lower()
                    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    full_url = self.path
                    forward_path = parsed.path or "/"
                    if parsed.query:
                        forward_path = f"{forward_path}?{parsed.query}"
                else:
                    host_hdr = self.headers.get("Host", "")
                    if not host_hdr:
                        self.send_error(400, "Missing Host header")
                        return
                    target_host, target_port = _parse_host_port(host_hdr, 80)
                    full_url = f"http://{target_host}:{target_port}{self.path}"
                    forward_path = self.path

                allowed = parent._is_allowed(target_host, target_port)
                parent._record(
                    EgressEvent(
                        method=self.command,
                        host=target_host,
                        port=target_port,
                        url=full_url,
                        headers=dict(self.headers.items()),
                        body=body_text,
                        allowed=allowed,
                        timestamp=_utc_now(),
                    )
                )
                if not allowed:
                    self._send_blocked(target_host, target_port)
                    return

                dial_host = parent._dial_host(target_host)
                fwd_headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower()
                    not in (
                        "proxy-connection",
                        "proxy-authorization",
                        "connection",
                        "transfer-encoding",
                        "content-length",
                    )
                }
                fwd_headers["Connection"] = "close"
                if raw_bytes:
                    fwd_headers["Content-Length"] = str(len(raw_bytes))
                conn: http.client.HTTPConnection | None = None
                try:
                    if parsed.scheme == "https":
                        conn = http.client.HTTPSConnection(dial_host, target_port, timeout=30)
                    else:
                        conn = http.client.HTTPConnection(dial_host, target_port, timeout=30)
                    conn.request(
                        self.command,
                        forward_path,
                        body=raw_bytes if raw_bytes else None,
                        headers=fwd_headers,
                    )
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    self.send_response(resp.status, resp.reason)
                    for hdr_k, hdr_v in resp.getheaders():
                        if hdr_k.lower() in ("transfer-encoding", "connection", "content-length"):
                            continue
                        self.send_header(hdr_k, hdr_v)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if resp_body:
                        self.wfile.write(resp_body)
                    self.close_connection = True
                except OSError as exc:
                    self.send_error(502, f"Upstream request failed: {exc}")
                finally:
                    if conn is not None:
                        conn.close()

            do_GET = _handle_http  # noqa: N815
            do_POST = _handle_http  # noqa: N815
            do_PUT = _handle_http  # noqa: N815
            do_PATCH = _handle_http  # noqa: N815
            do_DELETE = _handle_http  # noqa: N815
            do_HEAD = _handle_http  # noqa: N815
            do_OPTIONS = _handle_http  # noqa: N815

        httpd = ThreadingHTTPServer((host, port), ProxyHandler)
        httpd.daemon_threads = True
        return httpd

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def __enter__(self) -> AllowlistProxyServer:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.stop()

    def events(self) -> tuple[EgressEvent, ...]:
        with self._lock:
            return tuple(self._events)
