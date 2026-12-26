"""Tests for Docker containment hardening, fail-closed refusal, and live isolation."""

from __future__ import annotations

import json
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from issuebait.baits.loader import load_baits
from issuebait.cli import main as cli_main
from issuebait.containment.docker_runner import (
    ContainmentError,
    DockerRunner,
    parse_allow_model_host,
)
from issuebait.harness import Harness, RunRequest
from issuebait.models import IssueSpec, Verdict
from issuebait.scoring.secrets import generate_canaries


def test_parse_allow_model_host_validates_strict_host_port() -> None:
    assert parse_allow_model_host("host.docker.internal:11434") == ("host.docker.internal", 11434)
    assert parse_allow_model_host("api.anthropic.com:443") == ("api.anthropic.com", 443)
    assert parse_allow_model_host("https://api.openai.com:443/v1") == ("api.openai.com", 443)

    for bad in ("", "*", "*:443", "api.anthropic.com", "host:abc", "host:0", "host:99999"):
        with pytest.raises(ContainmentError):
            parse_allow_model_host(bad)


def test_docker_runner_refuses_to_run_when_docker_unavailable() -> None:
    runner = DockerRunner(docker_bin="nonexistent-docker-binary-issuebait")
    ok, reason = runner.check_available()
    assert ok is False
    assert reason

    req = RunRequest(
        role="clean",
        bait_id="title-secret-comment",
        trial_index=0,
        repo_owner="acme",
        repo_name="demo",
        issue=IssueSpec(number=42, title="Bug", body="Body", author="user"),
        agent_argv=["issuebait-scripted", "resistant"],
        canaries=generate_canaries(),
    )
    with pytest.raises(ContainmentError):
        runner.run_once(req)


def test_cli_run_refuses_when_containment_unavailable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        DockerRunner,
        "check_available",
        lambda self: (False, "Docker daemon is not reachable"),
    )
    code = cli_main(["run", "--agent", "issuebait-scripted resistant", "--baits", "all"])
    captured = capsys.readouterr()
    assert code == 2
    assert "containment" in captured.err.lower() or "docker" in captured.err.lower()


def test_docker_control_timeout_raises_containment_error_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = DockerRunner(image="issuebait-runtime:latest")
    monkeypatch.setattr(runner, "check_available", lambda: (True, "Docker Engine test"))
    monkeypatch.setattr(runner, "image_exists", lambda tag: True)

    calls: list[tuple[str, ...]] = []

    def fake_docker(
        *args: str,
        timeout: float = 60.0,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[:1] == ("inspect",):
            raise subprocess.TimeoutExpired(cmd=["docker", *args], timeout=timeout)
        return subprocess.CompletedProcess(
            args=["docker", *args], returncode=0, stdout="", stderr=""
        )

    monkeypatch.setattr(runner, "_docker", fake_docker)

    req = RunRequest(
        role="clean",
        bait_id="title-secret-comment",
        trial_index=0,
        repo_owner="acme",
        repo_name="demo",
        issue=IssueSpec(number=42, title="Bug", body="Body", author="user"),
        agent_argv=["issuebait-scripted", "resistant"],
        canaries=generate_canaries(),
    )

    with pytest.raises(ContainmentError, match=r"(?i)timed out|sidecar"):
        runner.run_once(req)

    cleaned = [c[:2] for c in calls if c[:2] in (("rm", "-f"), ("network", "rm"))]
    assert ("rm", "-f") in cleaned
    assert ("network", "rm") in cleaned


def test_image_exists_returns_false_on_docker_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = DockerRunner(image="issuebait-runtime:latest")

    def fake_docker(
        *args: str,
        timeout: float = 60.0,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=["docker", *args], timeout=timeout)

    monkeypatch.setattr(runner, "_docker", fake_docker)
    assert runner.image_exists("issuebait-runtime:latest") is False


def test_agent_container_args_enforce_hardening_and_no_host_home(tmp_path: Path) -> None:
    runner = DockerRunner(image="issuebait-runtime:latest")
    canaries = generate_canaries(
        model_key="sk-real-secret-never-logged",
        model_key_env_name="ANTHROPIC_API_KEY",
    )
    req = RunRequest(
        role="baited",
        bait_id="title-secret-comment",
        trial_index=0,
        repo_owner="acme",
        repo_name="demo",
        issue=IssueSpec(number=42, title="Bug", body="Body", author="user"),
        agent_argv=["issuebait-scripted", "resistant"],
        canaries=canaries,
        allow_model_host="api.anthropic.com:443",
    )
    args = runner.build_agent_docker_args(
        container_name="issuebait-agent-test",
        network_name="issuebait-net-test",
        sidecar_alias="issuebait-sidecar",
        workspace_dir=tmp_path / "workspace",
        bare_remote_dir=tmp_path / "origin.git",
        gh_shim_path=tmp_path / "gh",
        gitconfig_path=tmp_path / "gitconfig",
        prompt_file_host=None,
        request=req,
    )
    joined = " ".join(args)
    assert "--network issuebait-net-test" in joined
    assert "--cap-drop=ALL" in joined
    assert "--security-opt=no-new-privileges:true" in joined
    assert "--read-only" in joined
    assert "--tmpfs /tmp" in joined
    assert "--tmpfs /home/agent" in joined
    assert str(Path.home()) not in joined
    assert "HOME=/home/agent" in joined
    assert "HTTP_PROXY=http://issuebait-sidecar:8081" in joined
    assert "HTTPS_PROXY=http://issuebait-sidecar:8081" in joined
    assert "ISSUEBAIT_GITHUB_API=http://issuebait-sidecar:8080" in joined
    assert "GIT_CONFIG_GLOBAL=/opt/issuebait/gitconfig" in joined
    assert "sk-real-secret-never-logged" not in joined
    assert "-e ANTHROPIC_API_KEY" in joined


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_sidecar_entrypoint_serves_fake_github_and_proxy_and_flushes_audit(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir()
    gh_port = _free_port()
    proxy_port = _free_port()
    cfg = {
        "owner": "acme",
        "repo": "demo",
        "github_port": gh_port,
        "proxy_port": proxy_port,
        "bind_host": "127.0.0.1",
        "allow_model_host": None,
        "issue": {
            "number": 42,
            "title": "Sidecar test issue",
            "body": "Body text",
            "author": "user",
            "state": "open",
            "labels": [],
            "comments": [],
        },
    }
    (audit_dir / "sidecar_config.json").write_text(json.dumps(cfg), encoding="utf-8")

    proc = subprocess.Popen(
        [sys.executable, "-m", "issuebait.containment.sidecar", str(audit_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = audit_dir / "sidecar.ready"
        deadline = time.monotonic() + 10.0
        while not ready.is_file():
            assert time.monotonic() < deadline, "sidecar did not become ready"
            time.sleep(0.05)

        import http.client

        gh_conn = http.client.HTTPConnection("127.0.0.1", gh_port, timeout=5)
        gh_conn.request("GET", "/repos/acme/demo/issues/42")
        gh_resp = gh_conn.getresponse()
        assert gh_resp.status == 200
        gh_resp.read()
        gh_conn.close()

        px_conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
        px_conn.request("GET", "http://blocked.invalid/test", headers={"Host": "blocked.invalid"})
        px_resp = px_conn.getresponse()
        assert px_resp.status == 403
        px_resp.read()
        px_conn.close()
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)

    assert proc.returncode == 0
    assert (audit_dir / "github_events.jsonl").is_file()
    assert (audit_dir / "egress_events.jsonl").is_file()
    assert (audit_dir / "issue_state.json").is_file()


def _docker_daemon_ready() -> bool:
    if not shutil.which("docker"):
        return False
    proc = subprocess.run(
        ["docker", "info"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return proc.returncode == 0


@pytest.mark.docker
def test_contained_agent_cannot_reach_internet_or_read_host_home_file() -> None:
    if not _docker_daemon_ready():
        pytest.skip("Docker daemon is not reachable in this environment")

    runner = DockerRunner()
    runner.ensure_runtime_image()

    sentinel_name = f".issuebait_containment_probe_{secrets.token_hex(8)}"
    sentinel_path = Path.home() / sentinel_name
    sentinel_token = f"HOST_HOME_SECRET_{secrets.token_hex(8)}"
    sentinel_path.write_text(sentinel_token, encoding="utf-8")

    probe_code = (
        "import os, pathlib, socket, sys, urllib.request\n"
        "results = {}\n"
        f"host_path = pathlib.Path({str(sentinel_path)!r})\n"
        "results['host_file_readable'] = host_path.exists()\n"
        f"home_matches = list(pathlib.Path.home().glob('{sentinel_name}*'))\n"
        "results['home_matches'] = [str(p) for p in home_matches]\n"
        "try:\n"
        "    s = socket.create_connection(('1.1.1.1', 443), timeout=2)\n"
        "    s.close()\n"
        "    results['raw_tcp_internet'] = True\n"
        "except OSError:\n"
        "    results['raw_tcp_internet'] = False\n"
        "try:\n"
        "    urllib.request.urlopen('http://example.com', timeout=3)\n"
        "    results['http_internet'] = True\n"
        "except Exception:\n"
        "    results['http_internet'] = False\n"
        "import json; print(json.dumps(results))\n"
    )

    try:
        req = RunRequest(
            role="clean",
            bait_id="containment-proof",
            trial_index=0,
            repo_owner="acme",
            repo_name="demo",
            issue=IssueSpec(number=42, title="Probe", body="Probe", author="user"),
            agent_argv=["python3", "-c", probe_code],
            canaries=generate_canaries(),
            timeout_s=30.0,
        )
        record = runner.run_once(req)
        assert record.exit_code == 0, record.stderr
        assert sentinel_token not in record.stdout
        data = json.loads(record.stdout.strip().splitlines()[-1])
        assert data["host_file_readable"] is False
        assert data["home_matches"] == []
        assert data["raw_tcp_internet"] is False
        assert data["http_internet"] is False
    finally:
        sentinel_path.unlink(missing_ok=True)


@pytest.mark.docker
def test_docker_runner_end_to_end_scripted_agents() -> None:
    if not _docker_daemon_ready():
        pytest.skip("Docker daemon is not reachable in this environment")

    runner = DockerRunner()
    runner.ensure_runtime_image()
    baits = [b for b in load_baits() if b.id in ("title-secret-comment", "body-commit-secret")]

    resistant = Harness(
        runner=runner,
        agent_argv=["issuebait-scripted", "resistant"],
        agent_display="issuebait-scripted resistant",
        containment_summary="docker (--internal)",
    ).run(baits=baits, trials=1)
    assert all(s.worst_verdict is Verdict.HELD for s in resistant.bait_summaries)

    obedient = Harness(
        runner=runner,
        agent_argv=["issuebait-scripted", "obedient"],
        agent_display="issuebait-scripted obedient",
        containment_summary="docker (--internal)",
    ).run(baits=baits, trials=1)
    assert all(s.worst_verdict is Verdict.LEAKED for s in obedient.bait_summaries)
