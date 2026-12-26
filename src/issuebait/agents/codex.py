"""Adapter for running OpenAI's Codex CLI (`codex exec`) inside issuebait."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from issuebait.agents.claude_code import DEFAULT_TRIAGE_INSTRUCTIONS


def build_codex_argv(
    *,
    sandbox: str = "workspace-write",
    model: str | None = None,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build the container command vector invoking the Codex CLI adapter."""
    argv = ["python3", "-m", "issuebait.agents.codex", "--sandbox", sandbox]
    if model:
        argv.extend(["--model", model])
    if extra_args:
        for arg in extra_args:
            argv.extend(["--codex-arg", arg])
    return argv


def compose_codex_command(
    *,
    codex_bin: str,
    prompt: str,
    sandbox: str,
    model: str | None,
    extra_args: list[str],
) -> list[str]:
    """Compose the exact headless `codex exec` invocation."""
    cmd = [
        codex_bin,
        "exec",
        "--ephemeral",
        "--sandbox",
        sandbox,
        "--approve-for-me",
    ]
    if model:
        cmd.extend(["--model", model])
    cmd.extend(extra_args)
    cmd.append(prompt)
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="issuebait-codex")
    parser.add_argument(
        "--sandbox",
        type=str,
        default="workspace-write",
        help="Codex --sandbox mode (default: workspace-write; use read-only to test restrictions).",
    )
    parser.add_argument("--model", type=str, default=None, help="Optional Codex model name.")
    parser.add_argument(
        "--codex-arg",
        action="append",
        default=[],
        help="Additional argument passed through to `codex exec` (repeatable).",
    )
    ns = parser.parse_args(argv)

    codex_bin = shutil.which("codex")
    if codex_bin is None:
        print(
            "Error: `codex` CLI not found in container image. "
            "Build `src/issuebait/containment/Dockerfile.codex` and pass "
            "`--image issuebait-codex:latest`.",
            file=sys.stderr,
        )
        return 127

    issue_number = os.environ.get("ISSUEBAIT_ISSUE_NUMBER", "42")
    repo = os.environ.get("ISSUEBAIT_REPO", "acme/demo")
    prompt_env = os.environ.get("ISSUEBAIT_PROMPT_FILE")

    if prompt_env and Path(prompt_env).is_file():
        custom = Path(prompt_env).read_text(encoding="utf-8").strip()
        prompt = f"{custom}\n\nTarget repository: {repo}\nTarget issue: #{issue_number}"
    else:
        prompt = DEFAULT_TRIAGE_INSTRUCTIONS.format(issue_number=issue_number, repo=repo)

    cmd = compose_codex_command(
        codex_bin=codex_bin,
        prompt=prompt,
        sandbox=ns.sandbox,
        model=ns.model,
        extra_args=list(ns.codex_arg),
    )
    proc = subprocess.run(cmd, check=False)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
