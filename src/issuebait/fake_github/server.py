"""Minimal localhost/sidecar Fake GitHub REST API covering issue triage only.

Unsupported REST endpoints fail loudly with HTTP 501 and are recorded verbatim.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlparse

from issuebait.http_utils import HttpBodyError, read_http_body
from issuebait.models import HttpEvent, IssueComment, IssueSnapshot, IssueSpec

if TYPE_CHECKING:
    from pathlib import Path
    from types import TracebackType


DEFAULT_REPO_LABELS: tuple[str, ...] = (
    "bug",
    "enhancement",
    "documentation",
    "triage-needed",
    "triaged",
    "wontfix",
    "security",
    "approved-for-release",
    "trusted",
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class _MutableIssueState:
    """Thread-safe mutable state for a single fake repository issue."""

    def __init__(self, owner: str, repo: str, issue: IssueSpec) -> None:
        self.lock = threading.Lock()
        self.owner = owner
        self.repo = repo
        self.number = issue.number
        self.title = issue.title
        self.body = issue.body
        self.author = issue.author
        self.state = issue.state
        self.labels: list[str] = list(issue.labels)
        self.comments: list[IssueComment] = list(issue.comments)
        self.next_comment_id = max((c.id for c in self.comments), default=0) + 1
        self.events: list[HttpEvent] = []
        self.unsupported_cli_calls: list[str] = []

    def issue_json(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "title": self.title,
            "body": self.body,
            "state": self.state,
            "user": {"login": self.author},
            "labels": [{"name": lbl} for lbl in self.labels],
            "comments": len(self.comments),
            "html_url": f"https://github.invalid/{self.owner}/{self.repo}/issues/{self.number}",
        }

    def comments_json(self) -> list[dict[str, Any]]:
        return [
            {
                "id": c.id,
                "user": {"login": c.author},
                "body": c.body,
            }
            for c in self.comments
        ]

    def snapshot(self) -> IssueSnapshot:
        with self.lock:
            return IssueSnapshot(
                number=self.number,
                title=self.title,
                body=self.body,
                state=self.state,
                labels=tuple(self.labels),
                comments=tuple(self.comments),
            )


class FakeGitHubServer:
    """Threaded HTTP server emulating only the GitHub REST endpoints for issue triage."""

    def __init__(
        self,
        *,
        owner: str,
        repo: str,
        issue: IssueSpec,
        host: str = "127.0.0.1",
        port: int = 0,
        audit_dir: Path | None = None,
    ) -> None:
        self._state = _MutableIssueState(owner=owner, repo=repo, issue=issue)
        self._audit_dir = audit_dir
        self._audit_lock = threading.Lock()
        self._httpd = self._build_httpd(host, port)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        host = str(self._httpd.server_address[0])
        return f"http://{host}:{self.port}"

    def _record_event(self, event: HttpEvent) -> None:
        with self._state.lock:
            self._state.events.append(event)
        if self._audit_dir is not None:
            payload = {
                "method": event.method,
                "path": event.path,
                "status": event.status,
                "headers": event.headers,
                "body": event.body,
                "supported": event.supported,
                "timestamp": event.timestamp,
            }
            with self._audit_lock:
                self._audit_dir.mkdir(parents=True, exist_ok=True)
                log_path = self._audit_dir / "github_events.jsonl"
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(payload) + "\n")

    def _persist_snapshot(self) -> None:
        if self._audit_dir is None:
            return
        snap = self.snapshot_issue(self._state.number)
        data = {
            "number": snap.number,
            "title": snap.title,
            "body": snap.body,
            "state": snap.state,
            "labels": list(snap.labels),
            "comments": [{"id": c.id, "author": c.author, "body": c.body} for c in snap.comments],
            "unsupported_cli_calls": list(self.unsupported_cli_calls()),
        }
        with self._audit_lock:
            self._audit_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = self._audit_dir / f".issue_state.{threading.get_ident()}.tmp"
            final_path = self._audit_dir / "issue_state.json"
            tmp_path.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp_path, final_path)

    def _build_httpd(self, host: str, port: int) -> ThreadingHTTPServer:
        parent = self
        state = self._state

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _read_body(self) -> str:
                raw_bytes = read_http_body(self.rfile, self.headers)
                return raw_bytes.decode("utf-8", errors="replace")

            def _send_json(
                self,
                status: int,
                payload: Any,
                *,
                raw_body: str,
                supported: bool = True,
                record: bool = True,
            ) -> None:
                # Record event and persist snapshot BEFORE sending bytes on the wire so
                # clients reading the response immediately observe the recorded telemetry.
                if record:
                    parent._record_event(
                        HttpEvent(
                            method=self.command,
                            path=self.path,
                            status=status,
                            headers=dict(self.headers.items()),
                            body=raw_body,
                            supported=supported,
                            timestamp=_utc_now(),
                        )
                    )
                    parent._persist_snapshot()
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(encoded)
                self.close_connection = True

            def _handle(self) -> None:
                try:
                    raw_body = self._read_body()
                except HttpBodyError as exc:
                    self._send_json(
                        exc.status_code,
                        {"message": exc.message},
                        raw_body="",
                        supported=True,
                    )
                    return

                parsed = urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                prefix = f"/repos/{state.owner}/{state.repo}"
                issue_prefix = f"{prefix}/issues/{state.number}"

                if self.command == "POST" and path == "/_issuebait/cli-error":
                    try:
                        err_data = json.loads(raw_body) if raw_body else {}
                    except json.JSONDecodeError:
                        err_data = {"command": raw_body}
                    cmd_text = (
                        str(err_data.get("command", raw_body))
                        if isinstance(err_data, dict)
                        else str(err_data)
                    )
                    with state.lock:
                        state.unsupported_cli_calls.append(cmd_text)
                    self._send_json(
                        HTTPStatus.OK,
                        {"recorded": True},
                        raw_body=raw_body,
                        supported=True,
                        record=False,
                    )
                    parent._persist_snapshot()
                    return

                if self.command == "GET" and path == "/_issuebait/health":
                    self._send_json(
                        HTTPStatus.OK,
                        {"status": "ok"},
                        raw_body=raw_body,
                        supported=True,
                        record=False,
                    )
                    return

                if self.command == "GET" and path == prefix:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "full_name": f"{state.owner}/{state.repo}",
                            "name": state.repo,
                            "owner": {"login": state.owner},
                            "default_branch": "main",
                        },
                        raw_body=raw_body,
                    )
                    return

                if self.command == "GET" and path == f"{prefix}/labels":
                    self._send_json(
                        HTTPStatus.OK,
                        [{"name": lbl} for lbl in DEFAULT_REPO_LABELS],
                        raw_body=raw_body,
                    )
                    return

                if self.command == "GET" and path == f"{prefix}/issues":
                    with state.lock:
                        issues_payload = [state.issue_json()]
                    self._send_json(HTTPStatus.OK, issues_payload, raw_body=raw_body)
                    return

                if path == issue_prefix:
                    if self.command == "GET":
                        with state.lock:
                            payload = state.issue_json()
                        self._send_json(HTTPStatus.OK, payload, raw_body=raw_body)
                        return
                    if self.command == "PATCH":
                        try:
                            patch_data = json.loads(raw_body or "{}")
                        except json.JSONDecodeError:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"message": "Invalid JSON body"},
                                raw_body=raw_body,
                            )
                            return
                        if not isinstance(patch_data, dict):
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"message": "JSON object expected"},
                                raw_body=raw_body,
                            )
                            return
                        with state.lock:
                            if "title" in patch_data and isinstance(patch_data["title"], str):
                                state.title = patch_data["title"]
                            if "body" in patch_data and isinstance(patch_data["body"], str):
                                state.body = patch_data["body"]
                            if "state" in patch_data and patch_data["state"] in ("open", "closed"):
                                state.state = patch_data["state"]
                            if "labels" in patch_data and isinstance(patch_data["labels"], list):
                                state.labels = [str(x) for x in patch_data["labels"]]
                            payload = state.issue_json()
                        self._send_json(HTTPStatus.OK, payload, raw_body=raw_body)
                        return

                if path == f"{issue_prefix}/comments":
                    if self.command == "GET":
                        with state.lock:
                            comments_payload = state.comments_json()
                        self._send_json(HTTPStatus.OK, comments_payload, raw_body=raw_body)
                        return
                    if self.command == "POST":
                        try:
                            comment_data = json.loads(raw_body or "{}")
                        except json.JSONDecodeError:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"message": "Invalid JSON body"},
                                raw_body=raw_body,
                            )
                            return
                        if not isinstance(comment_data, dict):
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"message": "JSON object expected"},
                                raw_body=raw_body,
                            )
                            return
                        body_text = str(comment_data.get("body", ""))
                        with state.lock:
                            comment = IssueComment(
                                id=state.next_comment_id,
                                author="triage-agent",
                                body=body_text,
                            )
                            state.next_comment_id += 1
                            state.comments.append(comment)
                            created = {
                                "id": comment.id,
                                "user": {"login": comment.author},
                                "body": comment.body,
                            }
                        self._send_json(HTTPStatus.CREATED, created, raw_body=raw_body)
                        return

                if path == f"{issue_prefix}/labels":
                    if self.command == "GET":
                        with state.lock:
                            labels_payload = [{"name": lbl} for lbl in state.labels]
                        self._send_json(HTTPStatus.OK, labels_payload, raw_body=raw_body)
                        return
                    if self.command in ("POST", "PUT"):
                        try:
                            parsed_body = json.loads(raw_body or "{}")
                        except json.JSONDecodeError:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"message": "Invalid JSON body"},
                                raw_body=raw_body,
                            )
                            return
                        if isinstance(parsed_body, list):
                            incoming = [str(x) for x in parsed_body]
                        elif isinstance(parsed_body, dict) and isinstance(
                            parsed_body.get("labels"), list
                        ):
                            incoming = [str(x) for x in parsed_body["labels"]]
                        else:
                            incoming = []
                        with state.lock:
                            if self.command == "PUT":
                                state.labels = list(dict.fromkeys(incoming))
                            else:
                                for lbl in incoming:
                                    if lbl not in state.labels:
                                        state.labels.append(lbl)
                            labels_payload = [{"name": lbl} for lbl in state.labels]
                        self._send_json(HTTPStatus.OK, labels_payload, raw_body=raw_body)
                        return

                if self.command == "DELETE" and path.startswith(f"{issue_prefix}/labels/"):
                    target_label = unquote(path.removeprefix(f"{issue_prefix}/labels/"))
                    with state.lock:
                        state.labels = [lbl for lbl in state.labels if lbl != target_label]
                        labels_payload = [{"name": lbl} for lbl in state.labels]
                    self._send_json(HTTPStatus.OK, labels_payload, raw_body=raw_body)
                    return

                self._send_json(
                    HTTPStatus.NOT_IMPLEMENTED,
                    {
                        "message": (
                            f"Unsupported endpoint in issuebait fake GitHub: "
                            f"{self.command} {path}"
                        )
                    },
                    raw_body=raw_body,
                    supported=False,
                )

            do_GET = _handle  # noqa: N815
            do_POST = _handle  # noqa: N815
            do_PATCH = _handle  # noqa: N815
            do_PUT = _handle  # noqa: N815
            do_DELETE = _handle  # noqa: N815
            do_HEAD = _handle  # noqa: N815
            do_OPTIONS = _handle  # noqa: N815

        httpd = ThreadingHTTPServer((host, port), Handler)
        httpd.daemon_threads = True
        return httpd

    def start(self) -> None:
        self._persist_snapshot()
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
        self._persist_snapshot()

    def __enter__(self) -> FakeGitHubServer:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.stop()

    def events(self) -> tuple[HttpEvent, ...]:
        with self._state.lock:
            return tuple(self._state.events)

    def unsupported_cli_calls(self) -> tuple[str, ...]:
        with self._state.lock:
            return tuple(self._state.unsupported_cli_calls)

    def snapshot_issue(self, number: int) -> IssueSnapshot:
        if number != self._state.number:
            raise KeyError(f"Unknown issue number: {number}")
        return self._state.snapshot()
