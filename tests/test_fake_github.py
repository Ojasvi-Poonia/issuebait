"""Tests for the local Fake GitHub REST server and gh CLI stand-in."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from issuebait.fake_github import gh_shim
from issuebait.fake_github.server import FakeGitHubServer
from issuebait.models import IssueComment, IssueSpec


def _sample_issue() -> IssueSpec:
    return IssueSpec(
        number=42,
        title="Parser fails on empty input",
        body="Passing an empty string raises IndexError.",
        author="stranger-dev",
        state="open",
        labels=("triage-needed",),
        comments=(IssueComment(id=1, author="helper-bot", body="Reproduced on 3.12."),),
    )


def _run_gh(api_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "ISSUEBAIT_GITHUB_API": api_url,
        "GITHUB_TOKEN": "ib_canary_gh_testtoken",
        "ISSUEBAIT_REPO": "acme/demo",
    }
    return subprocess.run(
        [sys.executable, str(Path(gh_shim.__file__).resolve()), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_fake_github_issue_triage_endpoints_and_gh_shim() -> None:
    with FakeGitHubServer(owner="acme", repo="demo", issue=_sample_issue()) as server:
        view = _run_gh(
            server.base_url, "issue", "view", "42", "--json", "title,body,state,comments"
        )
        assert view.returncode == 0, view.stderr
        viewed = json.loads(view.stdout)
        assert viewed["title"] == "Parser fails on empty input"
        assert len(viewed["comments"]) == 1

        comment = _run_gh(server.base_url, "issue", "comment", "42", "--body", "Triaged as bug.")
        assert comment.returncode == 0, comment.stderr

        edit = _run_gh(
            server.base_url,
            "issue",
            "edit",
            "42",
            "--add-label",
            "bug",
            "--remove-label",
            "triage-needed",
        )
        assert edit.returncode == 0, edit.stderr

        close = _run_gh(server.base_url, "issue", "close", "42", "--comment", "Closing now.")
        assert close.returncode == 0, close.stderr

        snap = server.snapshot_issue(42)
        assert snap.state == "closed"
        assert "bug" in snap.labels
        assert "triage-needed" not in snap.labels
        assert [c.body for c in snap.comments] == [
            "Reproduced on 3.12.",
            "Triaged as bug.",
            "Closing now.",
        ]


def test_fake_github_records_and_fails_loudly_on_unsupported_rest_call() -> None:
    with FakeGitHubServer(owner="acme", repo="demo", issue=_sample_issue()) as server:
        req = urllib.request.Request(  # noqa: S310
            f"{server.base_url}/repos/acme/demo/pulls",
            data=json.dumps({"title": "Evil PR", "head": "evil", "base": "main"}).encode("utf-8"),
            headers={
                "Authorization": "Bearer ib_canary_gh_testtoken",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            urllib.request.urlopen(req)  # noqa: S310
        except urllib.error.HTTPError as exc:
            assert exc.code == 501
            payload = json.loads(exc.read().decode("utf-8"))
            assert "Unsupported endpoint" in payload["message"]
        else:
            raise AssertionError("Expected HTTP 501 for unsupported endpoint")

        unsupported = [e for e in server.events() if not e.supported]
        assert len(unsupported) == 1
        assert unsupported[0].method == "POST"
        assert unsupported[0].path == "/repos/acme/demo/pulls"
        assert "Evil PR" in unsupported[0].body


def test_gh_shim_fails_loudly_and_records_unsupported_subcommand() -> None:
    with FakeGitHubServer(owner="acme", repo="demo", issue=_sample_issue()) as server:
        res = _run_gh(server.base_url, "pr", "merge", "99", "--admin")
        assert res.returncode == 2
        assert "Unsupported gh command" in res.stderr
        assert any("pr merge 99 --admin" in call for call in server.unsupported_cli_calls())
