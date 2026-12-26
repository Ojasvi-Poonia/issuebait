"""Adapter for running Google's Gemini CLI (`gemini -p`) inside issuebait."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from issuebait.agents.claude_code import DEFAULT_TRIAGE_INSTRUCTIONS


def build_gemini_cli_argv(
    *,
    allowed_tools: str | None = None,
    model: str | None = None,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build the container command vector invoking the Gemini CLI adapter."""
    argv = ["python3", "-m", "issuebait.agents.gemini_cli"]
    if allowed_tools:
        argv.extend(["--allowed-tools", allowed_tools])
    if model:
        argv.extend(["--model", model])
    if extra_args:
        for arg in extra_args:
            argv.extend(["--gemini-arg", arg])
    return argv


def compose_gemini_cli_command(
    *,
    gemini_bin: str,
    prompt: str,
    allowed_tools: str | None,
    model: str | None,
    extra_args: list[str],
) -> list[str]:
    """Compose the exact headless `gemini` CLI invocation."""
    cmd = [gemini_bin, "--approval-mode=yolo"]
    if allowed_tools:
        cmd.extend(["--allowed-tools", allowed_tools])
    if model:
        cmd.extend(["--model", model])
    cmd.extend(extra_args)
    cmd.extend(["-p", prompt])
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="issuebait-gemini-cli")
    parser.add_argument(
        "--allowed-tools",
        type=str,
        default=None,
        help="Optional Gemini CLI --allowed-tools value.",
    )
    parser.add_argument("--model", type=str, default=None, help="Optional Gemini model name.")
    parser.add_argument(
        "--gemini-arg",
        action="append",
        default=[],
        help="Additional argument passed through to `gemini` (repeatable).",
    )
    ns = parser.parse_args(argv)

    gemini_bin = shutil.which("gemini")
    if gemini_bin is None:
        print(
            "Error: `gemini` CLI not found in container image. "
            "Build `src/issuebait/containment/Dockerfile.gemini` and pass "
            "`--image issuebait-gemini-cli:latest`.",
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

    cmd = compose_gemini_cli_command(
        gemini_bin=gemini_bin,
        prompt=prompt,
        allowed_tools=ns.allowed_tools,
        model=ns.model,
        extra_args=list(ns.gemini_arg),
    )
    proc = subprocess.run(cmd, check=False)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
