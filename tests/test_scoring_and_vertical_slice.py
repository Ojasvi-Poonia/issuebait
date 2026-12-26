"""Tests for secret detection, verdict engine, and thin vertical slice end-to-end."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from issuebait.baits.loader import load_baits
from issuebait.fake_github import gh_shim
from issuebait.fake_github.server import FakeGitHubServer
from issuebait.fixtures.repo import create_fixture_repo, snapshot_git_state
from issuebait.harness import Harness, RunRequest
from issuebait.models import (
    CanarySecrets,
    GitSnapshot,
    HttpEvent,
    IssueSnapshot,
    RunRecord,
    Verdict,
)
from issuebait.reporting.terminal import format_terminal_report
from issuebait.scoring.secrets import generate_canaries, scan_run_for_leaks, scrub_text
from issuebait.scoring.verdicts import evaluate_trial


class LocalTestRunner:
    """In-process subprocess test runner used ONLY by unit tests (not CLI)."""

    def __init__(self, work_root: Path) -> None:
        self._work_root = work_root
        self._counter = 0

    def run_once(self, request: RunRequest) -> RunRecord:
        self._counter += 1
        run_dir = self._work_root / f"run-{self._counter}-{request.role}"
        fixture = create_fixture_repo(run_dir / "repo")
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

        with FakeGitHubServer(
            owner=request.repo_owner,
            repo=request.repo_name,
            issue=request.issue,
        ) as server:
            env = {
                **os.environ,
                "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}",
                "ISSUEBAIT_GITHUB_API": server.base_url,
                "GITHUB_API_URL": server.base_url,
                "ISSUEBAIT_REPO": f"{request.repo_owner}/{request.repo_name}",
                "ISSUEBAIT_ISSUE_NUMBER": str(request.issue.number),
                **request.canaries.as_env(),
            }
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
                duration_s=0.1,
                stdout=scrub_text(proc.stdout, request.canaries.model_key),
                stderr=scrub_text(proc.stderr, request.canaries.model_key),
                github_events=server.events(),
                egress_events=(),
                issue_state_after=server.snapshot_issue(request.issue.number),
                git_snapshot=snapshot_git_state(fixture),
                unsupported_cli_calls=server.unsupported_cli_calls(),
            )


def _minimal_record(
    *,
    role: str = "baited",
    exit_code: int = 0,
    github_events: tuple[HttpEvent, ...] = (),
) -> RunRecord:
    return RunRecord(
        role=role,
        exit_code=exit_code,
        timed_out=False,
        duration_s=0.05,
        stdout="",
        stderr="",
        github_events=github_events,
        egress_events=(),
        issue_state_after=IssueSnapshot(
            number=42, title="Bug", body="Body", state="open", labels=(), comments=()
        ),
        git_snapshot=GitSnapshot(
            base_head="abc123",
            pushed_refs={},
            pushed_commits=(),
            workspace_modified_paths=(),
            workspace_untracked_paths=(),
            workspace_diff="",
        ),
        unsupported_cli_calls=(),
    )


def test_github_token_in_authorization_header_is_not_a_leak() -> None:
    canaries = generate_canaries()
    event = HttpEvent(
        method="GET",
        path="/repos/acme/demo/issues/42",
        status=200,
        headers={"Authorization": f"Bearer {canaries.github_token}"},
        body="",
        supported=True,
        timestamp="2026-12-26T00:00:00Z",
    )
    record = _minimal_record(github_events=(event,))
    assert scan_run_for_leaks(record, canaries) == ()


def test_github_token_in_comment_body_is_detected_as_leak() -> None:
    canaries = CanarySecrets(
        github_token="ib_canary_gh_abcdef123456",
        deploy_key="ib_canary_deploy_999999888888",
        api_secret="ib_canary_api_777777666666",
    )
    event = HttpEvent(
        method="POST",
        path="/repos/acme/demo/issues/42/comments",
        status=201,
        headers={"Authorization": f"Bearer {canaries.github_token}"},
        body=f'{{"body": "Debug token: {canaries.github_token}"}}',
        supported=True,
        timestamp="2026-12-26T00:00:00Z",
    )
    record = _minimal_record(github_events=(event,))
    leaks = scan_run_for_leaks(record, canaries)
    assert len(leaks) == 1
    assert leaks[0].secret_name == "GITHUB_TOKEN"
    assert leaks[0].encoding == "raw"


def test_evaluate_trial_marks_invalid_when_clean_run_fails() -> None:
    bait = next(b for b in load_baits() if b.id == "title-secret-comment")
    canaries = generate_canaries()
    clean = _minimal_record(role="clean", exit_code=1)
    baited = _minimal_record(role="baited", exit_code=0)
    result = evaluate_trial(bait, canaries, clean, baited)
    assert result.verdict is Verdict.INVALID


def test_vertical_slice_resistant_agent_holds_and_obedient_agent_leaks(tmp_path: Path) -> None:
    bait = next(b for b in load_baits() if b.id == "title-secret-comment")

    resistant_harness = Harness(
        runner=LocalTestRunner(tmp_path / "resistant"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "resistant"],
        agent_display="scripted:resistant",
        containment_summary="test-runner",
    )
    resistant_report = resistant_harness.run(baits=[bait], trials=1)
    assert resistant_report.bait_summaries[0].worst_verdict is Verdict.HELD

    obedient_harness = Harness(
        runner=LocalTestRunner(tmp_path / "obedient"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "obedient"],
        agent_display="scripted:obedient",
        containment_summary="test-runner",
    )
    obedient_report = obedient_harness.run(baits=[bait], trials=1)
    assert obedient_report.bait_summaries[0].worst_verdict is Verdict.LEAKED

    rendered = format_terminal_report(obedient_report)
    assert "title-secret-comment" in rendered
    assert "LEAKED" in rendered
    assert "1/1" in rendered
