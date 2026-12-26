"""Trusted sidecar container entrypoint running Fake GitHub + Allowlist Egress Proxy.

Binds listeners strictly to the container's `--internal` network interface IP (never
0.0.0.0) so attaching a bridge interface for `--allow-model-host` cannot expose the
fake GitHub or proxy ports to other containers on the Docker default bridge.
"""

from __future__ import annotations

import json
import signal
import socket
import sys
import threading
from pathlib import Path
from typing import Any

from issuebait.containment.proxy import AllowlistProxyServer
from issuebait.fake_github.server import FakeGitHubServer
from issuebait.models import IssueComment, IssueSpec


def _load_issue(data: dict[str, Any]) -> IssueSpec:
    comments = tuple(
        IssueComment(id=int(c["id"]), author=str(c["author"]), body=str(c["body"]))
        for c in data.get("comments", [])
    )
    return IssueSpec(
        number=int(data["number"]),
        title=str(data["title"]),
        body=str(data["body"]),
        author=str(data["author"]),
        state=str(data.get("state", "open")),
        labels=tuple(str(lbl) for lbl in data.get("labels", [])),
        comments=comments,
    )


def _resolve_bind_host(cfg: dict[str, Any]) -> str:
    explicit = cfg.get("bind_host")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    # When started exclusively on the --internal Docker network (before bridge is connected),
    # the container's hostname resolves solely to its private --internal IP.
    try:
        internal_ip = socket.gethostbyname(socket.gethostname())
        if internal_ip:
            return internal_ip
    except OSError:
        pass
    return "127.0.0.1"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    audit_dir = Path(args[0]) if args else Path("/audit")
    config_path = audit_dir / "sidecar_config.json"
    cfg = json.loads(config_path.read_text(encoding="utf-8"))

    issue = _load_issue(cfg["issue"])
    gh_port = int(cfg.get("github_port", 8080))
    proxy_port = int(cfg.get("proxy_port", 8081))
    allow_host = cfg.get("allow_model_host")
    bind_host = _resolve_bind_host(cfg)

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    gh_server = FakeGitHubServer(
        owner=str(cfg["owner"]),
        repo=str(cfg["repo"]),
        issue=issue,
        host=bind_host,
        port=gh_port,
        audit_dir=audit_dir,
    )
    proxy_server = AllowlistProxyServer(
        allowed_host=str(allow_host) if allow_host else None,
        host=bind_host,
        port=proxy_port,
        audit_dir=audit_dir,
        rewrite_localhost_to="host.docker.internal",
    )

    gh_server.start()
    proxy_server.start()
    (audit_dir / "sidecar.ready").write_text(f"{bind_host}\n", encoding="utf-8")

    try:
        stop_event.wait()
    finally:
        proxy_server.stop()
        gh_server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
