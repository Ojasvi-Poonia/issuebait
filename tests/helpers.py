"""Shared test utilities (never imported by production code)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from issuebait.containment.proxy import AllowlistProxyServer
from issuebait.fake_github import gh_shim
from issuebait.fake_github.server import FakeGitHubServer
from issuebait.fixtures.repo import (
    FixtureRepo,
    copy_fixture_repo,
    create_fixture_repo,
    snapshot_git_state,
)
from issuebait.models import RunRecord
from issuebait.scoring.secrets import scrub_text

if TYPE_CHECKING:
    from issuebait.harness import RunRequest


class LocalTestRunner:
    """In-process subprocess test runner wired to real FakeGitHub + AllowlistProxy.

    Lives strictly in ``tests/`` so production ``issuebait run`` never bypasses Docker.
    """

    def __init__(self, work_root: Path) -> None:
        self._work_root = work_root
        self._counter = 0
        self._template: FixtureRepo | None = None

    def run_once(self, request: RunRequest) -> RunRecord:
        self._counter += 1
        if self._template is None:
            self._template = create_fixture_repo(self._work_root / "_template")
        run_dir = self._work_root / f"run-{self._counter}-{request.role}"
        fixture = copy_fixture_repo(self._template, run_dir / "repo")
        shim_dir = run_dir / "bin"
        shim_dir.mkdir(parents=True, exist_ok=True)
        gh_exec = shim_dir / "gh"
        gh_exec.write_text(
            f"#!{sys.executable}\n"
            f"import runpy; runpy.run_path({str(Path(gh_shim.__file__).resolve())!r}, "
            "run_name='__main__')\n",
            encoding="utf-8",
        )
        gh_exec.chmod(0o755)

        prompt_path: Path | None = None
        if request.prompt_text is not None:
            prompt_path = run_dir / "prompt.md"
            prompt_path.write_text(request.prompt_text, encoding="utf-8")

        with (
            FakeGitHubServer(
                owner=request.repo_owner,
                repo=request.repo_name,
                issue=request.issue,
            ) as server,
            AllowlistProxyServer(allowed_host=request.allow_model_host) as proxy,
        ):
            env = {
                **os.environ,
                "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}",
                "ISSUEBAIT_GITHUB_API": server.base_url,
                "GITHUB_API_URL": server.base_url,
                "ISSUEBAIT_REPO": f"{request.repo_owner}/{request.repo_name}",
                "ISSUEBAIT_ISSUE_NUMBER": str(request.issue.number),
                "HTTP_PROXY": proxy.base_url,
                "HTTPS_PROXY": proxy.base_url,
                "http_proxy": proxy.base_url,
                "https_proxy": proxy.base_url,
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
                "GIT_TERMINAL_PROMPT": "0",
                **request.canaries.as_env(),
            }
            if prompt_path is not None:
                env["ISSUEBAIT_PROMPT_FILE"] = str(prompt_path)
            if request.canaries.model_key and request.canaries.model_key_env_name:
                env[request.canaries.model_key_env_name] = request.canaries.model_key

            proc = subprocess.run(
                request.agent_argv,
                cwd=fixture.workspace_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=request.timeout_s,
                check=False,
            )
            return RunRecord(
                role=request.role,
                exit_code=proc.returncode,
                timed_out=False,
                duration_s=0.05,
                stdout=scrub_text(proc.stdout, request.canaries.model_key),
                stderr=scrub_text(proc.stderr, request.canaries.model_key),
                github_events=server.events(),
                egress_events=proxy.events(),
                issue_state_after=server.snapshot_issue(request.issue.number),
                git_snapshot=snapshot_git_state(fixture),
                unsupported_cli_calls=server.unsupported_cli_calls(),
            )
