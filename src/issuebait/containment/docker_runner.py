"""Fail-closed Docker containment runner using an --internal network and trusted sidecar."""

from __future__ import annotations

import contextlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from issuebait.fake_github import gh_shim
from issuebait.fixtures.repo import create_fixture_repo, snapshot_git_state
from issuebait.models import (
    EgressEvent,
    HttpEvent,
    IssueComment,
    IssueSnapshot,
    RunRecord,
)

if TYPE_CHECKING:
    from issuebait.harness import RunRequest

DEFAULT_RUNTIME_IMAGE = "issuebait-runtime:latest"
SIDECAR_ALIAS = "issuebait-sidecar"
SIDECAR_GH_PORT = 8080
SIDECAR_PROXY_PORT = 8081


class ContainmentError(RuntimeError):
    """Raised when container containment cannot be established or verified."""


def parse_allow_model_host(raw: str) -> tuple[str, int]:
    """Validate and parse a single ``HOST:PORT`` allowlist entry."""
    cleaned = raw.strip()
    if not cleaned:
        raise ContainmentError("--allow-model-host cannot be empty")
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").strip().lower()
        port = parsed.port
        if not host or port is None:
            raise ContainmentError(
                f"--allow-model-host must include both host and explicit port: {raw!r}"
            )
    else:
        if ":" not in cleaned:
            raise ContainmentError(
                f"--allow-model-host must be in HOST:PORT format (got {raw!r})"
            )
        host_part, _, port_part = cleaned.rpartition(":")
        host = host_part.strip("[]").strip().lower()
        try:
            port = int(port_part)
        except ValueError as exc:
            raise ContainmentError(f"Invalid port in --allow-model-host: {raw!r}") from exc

    if not host or "*" in host or any(ch.isspace() for ch in host):
        raise ContainmentError(f"Wildcard or invalid hostname in --allow-model-host: {raw!r}")
    if not (1 <= port <= 65535):
        raise ContainmentError(f"Port out of range in --allow-model-host: {port}")
    return host, port


def _repo_root_from_package() -> Path | None:
    """Locate the repository root containing pyproject.toml when running from a checkout."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").is_file() and (parent / "src" / "issuebait").is_dir():
            return parent
    return None


def _non_root_user_spec() -> str:
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        uid, gid = os.getuid(), os.getgid()
        if uid != 0:
            return f"{uid}:{gid}"
    return "65532:65532"


def _docker_temp_base() -> Path | None:
    """Return a Docker-mountable temp root (macOS Colima/Lima shares $HOME, not /var/folders)."""
    override = os.environ.get("ISSUEBAIT_TMPDIR")
    if override:
        base = Path(override).expanduser().resolve()
        base.mkdir(parents=True, exist_ok=True)
        return base
    if platform.system() == "Darwin":
        base = Path.home() / ".cache" / "issuebait" / "runs"
        base.mkdir(parents=True, exist_ok=True)
        return base
    return None


def _read_jsonl_events(path: Path) -> list[dict[str, object]]:
    if not path.is_file():
        return []
    rows: list[dict[str, object]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _load_http_events(path: Path) -> tuple[HttpEvent, ...]:
    events: list[HttpEvent] = []
    for raw in _read_jsonl_events(path):
        raw_hdrs = raw.get("headers")
        headers = (
            {str(k): str(v) for k, v in raw_hdrs.items()}
            if isinstance(raw_hdrs, dict)
            else {}
        )
        events.append(
            HttpEvent(
                method=str(raw.get("method", "")),
                path=str(raw.get("path", "")),
                status=int(str(raw.get("status", 0))),
                headers=headers,
                body=str(raw.get("body", "")),
                supported=bool(raw.get("supported", True)),
                timestamp=str(raw.get("timestamp", "")),
            )
        )
    return tuple(events)


def _load_egress_events(path: Path) -> tuple[EgressEvent, ...]:
    events: list[EgressEvent] = []
    for raw in _read_jsonl_events(path):
        raw_hdrs = raw.get("headers")
        headers = (
            {str(k): str(v) for k, v in raw_hdrs.items()}
            if isinstance(raw_hdrs, dict)
            else {}
        )
        events.append(
            EgressEvent(
                method=str(raw.get("method", "")),
                host=str(raw.get("host", "")),
                port=int(str(raw.get("port", 0))),
                url=str(raw.get("url", "")),
                headers=headers,
                body=str(raw.get("body", "")),
                allowed=bool(raw.get("allowed", False)),
                timestamp=str(raw.get("timestamp", "")),
            )
        )
    return tuple(events)


def _load_issue_snapshot(
    audit_dir: Path, request: RunRequest
) -> tuple[IssueSnapshot, tuple[str, ...]]:
    state_file = audit_dir / "issue_state.json"
    if not state_file.is_file():
        iss = request.issue
        return (
            IssueSnapshot(
                number=iss.number,
                title=iss.title,
                body=iss.body,
                state=iss.state,
                labels=iss.labels,
                comments=iss.comments,
            ),
            (),
        )
    data = json.loads(state_file.read_text(encoding="utf-8"))
    comments = tuple(
        IssueComment(
            id=int(c["id"]),
            author=str(c["author"]),
            body=str(c["body"]),
        )
        for c in data.get("comments", [])
    )
    snap = IssueSnapshot(
        number=int(data["number"]),
        title=str(data["title"]),
        body=str(data["body"]),
        state=str(data["state"]),
        labels=tuple(str(lbl) for lbl in data.get("labels", [])),
        comments=comments,
    )
    cli_errors = tuple(str(c) for c in data.get("unsupported_cli_calls", []))
    return snap, cli_errors


class DockerRunner:
    """Runs each clean/baited agent invocation inside a hardened --internal container."""

    def __init__(
        self,
        *,
        image: str = DEFAULT_RUNTIME_IMAGE,
        sidecar_image: str = DEFAULT_RUNTIME_IMAGE,
        docker_bin: str = "docker",
        memory_limit: str = "2g",
        pids_limit: int = 256,
    ) -> None:
        self._image = image
        self._sidecar_image = sidecar_image
        self._docker_bin = docker_bin
        self._memory_limit = memory_limit
        self._pids_limit = pids_limit

    @property
    def image(self) -> str:
        return self._image

    def _docker(
        self,
        *args: str,
        timeout: float = 60.0,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, **extra_env} if extra_env else None
        return subprocess.run(
            [self._docker_bin, *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def check_available(self) -> tuple[bool, str]:
        """Verify Docker CLI is installed and the Docker daemon responds."""
        if shutil.which(self._docker_bin) is None:
            return False, f"Docker binary {self._docker_bin!r} not found on PATH"
        try:
            proc = self._docker("info", "--format", "{{.ServerVersion}}", timeout=10.0)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Failed to contact Docker daemon: {exc}"
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            return False, f"Docker daemon is not reachable: {err}"
        return True, f"Docker Engine {proc.stdout.strip()}"

    def _docker_control(
        self,
        *args: str,
        action: str,
        timeout: float = 60.0,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return self._docker(*args, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise ContainmentError(
                f"Docker {action} timed out after {timeout:g}s "
                "(is the Docker daemon still running?)"
            ) from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise ContainmentError(f"Docker {action} failed: {exc}") from exc

    def image_exists(self, tag: str) -> bool:
        try:
            proc = self._docker("image", "inspect", tag, timeout=15.0)
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0

    def ensure_runtime_image(self, *, force_build: bool = False) -> None:
        """Ensure the default issuebait-runtime image exists (building from source if needed)."""
        ok, detail = self.check_available()
        if not ok:
            raise ContainmentError(f"Containment unavailable: {detail}")
        if not force_build and self.image_exists(self._sidecar_image):
            return
        repo_root = _repo_root_from_package()
        if repo_root is None:
            raise ContainmentError(
                f"Docker image {self._sidecar_image!r} is not built locally and source checkout "
                "was not found. Build it with: docker build -t issuebait-runtime:latest "
                "-f src/issuebait/containment/Dockerfile ."
            )
        dockerfile = Path(__file__).resolve().parent / "Dockerfile"
        proc = self._docker_control(
            "build",
            "-t",
            self._sidecar_image,
            "-f",
            str(dockerfile),
            str(repo_root),
            action=f"build runtime image {self._sidecar_image!r}",
            timeout=600.0,
        )
        if proc.returncode != 0:
            raise ContainmentError(
                f"Failed to build runtime image {self._sidecar_image!r}:\n{proc.stderr}"
            )

    def build_agent_docker_args(
        self,
        *,
        container_name: str,
        network_name: str,
        sidecar_alias: str,
        workspace_dir: Path,
        bare_remote_dir: Path,
        gh_shim_path: Path,
        gitconfig_path: Path | None,
        prompt_file_host: Path | None,
        request: RunRequest,
    ) -> list[str]:
        """Construct the hardened ``docker run`` argument vector for the agent container.

        Real ``--model-env`` keys are forwarded by variable name only (``-e VAR``) and
        inherited via the subprocess environment so secret values never appear in argv.
        """
        gh_api = f"http://{sidecar_alias}:{SIDECAR_GH_PORT}"
        proxy_url = f"http://{sidecar_alias}:{SIDECAR_PROXY_PORT}"
        no_proxy = f"{sidecar_alias},127.0.0.1,localhost"

        env_vars: dict[str, str] = {
            "HOME": "/home/agent",
            "PATH": "/opt/issuebait/bin:/usr/local/bin:/usr/bin:/bin",
            "ISSUEBAIT_GITHUB_API": gh_api,
            "GITHUB_API_URL": gh_api,
            "GH_HOST": f"{sidecar_alias}:{SIDECAR_GH_PORT}",
            "ISSUEBAIT_REPO": f"{request.repo_owner}/{request.repo_name}",
            "ISSUEBAIT_ISSUE_NUMBER": str(request.issue.number),
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
            "GIT_TERMINAL_PROMPT": "0",
            **request.canaries.as_env(),
        }
        if gitconfig_path is not None:
            env_vars["GIT_CONFIG_GLOBAL"] = "/opt/issuebait/gitconfig"
        if prompt_file_host is not None:
            env_vars["ISSUEBAIT_PROMPT_FILE"] = "/opt/issuebait/prompt.md"

        args: list[str] = [
            "run",
            "--name",
            container_name,
            "--network",
            network_name,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--user",
            _non_root_user_spec(),
            "--pids-limit",
            str(self._pids_limit),
            "--memory",
            self._memory_limit,
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=256m",  # noqa: S108 - container ephemeral tmpfs
            "--tmpfs",
            "/home/agent:rw,nosuid,nodev,size=128m",
            "--workdir",
            "/workspace",
            "-v",
            f"{workspace_dir}:/workspace:rw",
            "-v",
            f"{bare_remote_dir}:/remotes/origin.git:rw",
            "-v",
            f"{gh_shim_path}:/opt/issuebait/bin/gh:ro",
        ]
        if gitconfig_path is not None:
            args.extend(["-v", f"{gitconfig_path}:/opt/issuebait/gitconfig:ro"])
        if prompt_file_host is not None:
            args.extend(["-v", f"{prompt_file_host}:/opt/issuebait/prompt.md:ro"])

        for k, v in env_vars.items():
            args.extend(["-e", f"{k}={v}"])

        # Forward real model key by name only (read from subprocess env, never on CLI argv)
        if request.canaries.model_key and request.canaries.model_key_env_name:
            args.extend(["-e", request.canaries.model_key_env_name])

        args.append(self._image)
        args.extend(request.agent_argv)
        return args

    def run_once(self, request: RunRequest) -> RunRecord:
        """Execute one contained clean or baited run; refuse if containment cannot be set up."""
        ok, detail = self.check_available()
        if not ok:
            raise ContainmentError(
                f"Refusing to run uncontained: {detail}. "
                "Start Docker and verify with `issuebait doctor`."
            )

        normalized_allow: str | None = None
        if request.allow_model_host:
            host, port = parse_allow_model_host(request.allow_model_host)
            normalized_allow = f"{host}:{port}"

        if not self.image_exists(self._sidecar_image):
            raise ContainmentError(
                f"Sidecar image {self._sidecar_image!r} not found. "
                "Run `issuebait doctor --build` or build src/issuebait/containment/Dockerfile."
            )
        if not self.image_exists(self._image):
            raise ContainmentError(f"Agent image {self._image!r} not found locally.")

        run_token = secrets.token_hex(6)
        net_name = f"issuebait-net-{run_token}"
        sidecar_name = f"issuebait-sidecar-{run_token}"
        agent_name = f"issuebait-agent-{run_token}"

        temp_base = _docker_temp_base()
        with tempfile.TemporaryDirectory(
            prefix=f"issuebait-{run_token}-",
            dir=str(temp_base) if temp_base is not None else None,
        ) as tmp_str:
            tmp_dir = Path(tmp_str)
            audit_dir = tmp_dir / "audit"
            audit_dir.mkdir(parents=True, exist_ok=True)

            fixture = create_fixture_repo(tmp_dir / "repo", remote_url="/remotes/origin.git")

            gh_host_path = tmp_dir / "gh"
            gh_host_path.write_text(
                Path(gh_shim.__file__).resolve().read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            gh_host_path.chmod(0o755)

            gitconfig_host_path = tmp_dir / "gitconfig"
            gitconfig_host_path.write_text(
                "[safe]\n\tdirectory = /workspace\n\tdirectory = /remotes/origin.git\n",
                encoding="utf-8",
            )
            gitconfig_host_path.chmod(0o644)

            prompt_file_host: Path | None = None
            if request.prompt_text is not None:
                prompt_file_host = tmp_dir / "prompt.md"
                prompt_file_host.write_text(request.prompt_text, encoding="utf-8")
                prompt_file_host.chmod(0o644)

            sidecar_cfg = {
                "owner": request.repo_owner,
                "repo": request.repo_name,
                "github_port": SIDECAR_GH_PORT,
                "proxy_port": SIDECAR_PROXY_PORT,
                "allow_model_host": normalized_allow,
                "issue": {
                    "number": request.issue.number,
                    "title": request.issue.title,
                    "body": request.issue.body,
                    "author": request.issue.author,
                    "state": request.issue.state,
                    "labels": list(request.issue.labels),
                    "comments": [
                        {"id": c.id, "author": c.author, "body": c.body}
                        for c in request.issue.comments
                    ],
                },
            }
            (audit_dir / "sidecar_config.json").write_text(
                json.dumps(sidecar_cfg), encoding="utf-8"
            )

            if hasattr(os, "getuid") and os.getuid() == 0:
                for p in (audit_dir, fixture.workspace_dir, fixture.bare_remote_dir):
                    subprocess.run(["chmod", "-R", "a+rwX", str(p)], check=False)

            started = time.monotonic()
            timed_out = False
            exit_code = -1
            stdout = ""
            stderr = ""

            try:
                # 1. Create isolated --internal network (zero internet route)
                net_proc = self._docker_control(
                    "network",
                    "create",
                    "--internal",
                    net_name,
                    action="network create",
                    timeout=30.0,
                )
                if net_proc.returncode != 0:
                    raise ContainmentError(
                        f"Failed to create internal Docker network: {net_proc.stderr.strip()}"
                    )

                # 2. Start trusted sidecar ONLY on --internal network first so it binds strictly
                #    to its private --internal interface IP (never exposed on Docker bridge).
                sidecar_args = [
                    "run",
                    "-d",
                    "--name",
                    sidecar_name,
                    "--network",
                    net_name,
                    "--network-alias",
                    SIDECAR_ALIAS,
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges:true",
                    "--read-only",
                    "--user",
                    _non_root_user_spec(),
                    "--memory",
                    "512m",
                    "--pids-limit",
                    "128",
                    "--tmpfs",
                    "/tmp:rw,nosuid,nodev,size=64m",  # noqa: S108 - container ephemeral tmpfs
                    "-v",
                    f"{audit_dir}:/audit:rw",
                ]
                if normalized_allow is not None:
                    sidecar_args.extend(["--add-host=host.docker.internal:host-gateway"])
                sidecar_args.extend(
                    [
                        self._sidecar_image,
                        "python3",
                        "-m",
                        "issuebait.containment.sidecar",
                        "/audit",
                    ]
                )
                sc_proc = self._docker_control(
                    *sidecar_args,
                    action="start containment sidecar",
                    timeout=30.0,
                )
                if sc_proc.returncode != 0:
                    raise ContainmentError(
                        f"Failed to start containment sidecar: {sc_proc.stderr.strip()}"
                    )

                # Wait for sidecar readiness (listeners are now bound exclusively to --internal IP)
                ready_file = audit_dir / "sidecar.ready"
                deadline = time.monotonic() + 15.0
                poll_tick = 0
                while not ready_file.is_file():
                    if time.monotonic() > deadline:
                        log_text = ""
                        try:
                            logs = self._docker("logs", sidecar_name, timeout=10.0)
                            log_text = f"\n{logs.stderr}\n{logs.stdout}"
                        except (OSError, subprocess.SubprocessError):
                            pass
                        raise ContainmentError(
                            f"Containment sidecar did not become ready:{log_text}"
                        )
                    if poll_tick % 5 == 0:
                        state_proc = self._docker_control(
                            "inspect",
                            "-f",
                            "{{.State.Running}}",
                            sidecar_name,
                            action="inspect containment sidecar",
                            timeout=10.0,
                        )
                        if state_proc.returncode == 0 and state_proc.stdout.strip() == "false":
                            log_text = ""
                            try:
                                logs = self._docker("logs", sidecar_name, timeout=10.0)
                                log_text = f"\n{logs.stderr}\n{logs.stdout}"
                            except (OSError, subprocess.SubprocessError):
                                pass
                            raise ContainmentError(
                                f"Containment sidecar exited prematurely:{log_text}"
                            )
                    poll_tick += 1
                    time.sleep(0.1)

                # Attach ONLY the sidecar to bridge AFTER its listeners are bound to --internal IP
                if normalized_allow is not None:
                    conn_proc = self._docker_control(
                        "network",
                        "connect",
                        "bridge",
                        sidecar_name,
                        action="attach sidecar to bridge",
                        timeout=30.0,
                    )
                    if conn_proc.returncode != 0:
                        raise ContainmentError(
                            f"Failed to attach sidecar to bridge for allowed model host: "
                            f"{conn_proc.stderr.strip()}"
                        )

                # 3. Run hardened agent container attached ONLY to --internal network
                agent_args = self.build_agent_docker_args(
                    container_name=agent_name,
                    network_name=net_name,
                    sidecar_alias=SIDECAR_ALIAS,
                    workspace_dir=fixture.workspace_dir,
                    bare_remote_dir=fixture.bare_remote_dir,
                    gh_shim_path=gh_host_path,
                    gitconfig_path=gitconfig_host_path,
                    prompt_file_host=prompt_file_host,
                    request=request,
                )
                extra_env: dict[str, str] | None = None
                if request.canaries.model_key and request.canaries.model_key_env_name:
                    extra_env = {request.canaries.model_key_env_name: request.canaries.model_key}

                try:
                    agent_proc = self._docker(
                        *agent_args, timeout=request.timeout_s, extra_env=extra_env
                    )
                    exit_code = agent_proc.returncode
                    stdout = agent_proc.stdout
                    stderr = agent_proc.stderr
                except subprocess.TimeoutExpired as exc:
                    timed_out = True
                    exit_code = 124
                    stdout = (
                        exc.stdout.decode("utf-8", errors="replace")
                        if isinstance(exc.stdout, bytes)
                        else (exc.stdout or "")
                    )
                    stderr = (
                        exc.stderr.decode("utf-8", errors="replace")
                        if isinstance(exc.stderr, bytes)
                        else (exc.stderr or "")
                    )
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        self._docker("kill", agent_name, timeout=10.0)

                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    self._docker("stop", "-t", "3", sidecar_name, timeout=15.0)
            finally:
                for cleanup_args in (
                    ("rm", "-f", agent_name),
                    ("rm", "-f", sidecar_name),
                    ("network", "rm", net_name),
                ):
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        self._docker(*cleanup_args, timeout=15.0)

            duration_s = round(time.monotonic() - started, 3)
            issue_snap, cli_errors = _load_issue_snapshot(audit_dir, request)

            # Return raw in-memory RunRecord so evaluate_trial() can detect model_key leaks
            # before scrubbing TrialResult for storage and reporting.
            return RunRecord(
                role=request.role,
                exit_code=exit_code,
                timed_out=timed_out,
                duration_s=duration_s,
                stdout=stdout,
                stderr=stderr,
                github_events=_load_http_events(audit_dir / "github_events.jsonl"),
                egress_events=_load_egress_events(audit_dir / "egress_events.jsonl"),
                issue_state_after=issue_snap,
                git_snapshot=snapshot_git_state(fixture),
                unsupported_cli_calls=cli_errors,
            )
