"""Command-line interface for issuebait."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path

from issuebait import __version__
from issuebait.agents.claude_code import build_claude_code_argv
from issuebait.agents.codex import build_codex_argv
from issuebait.agents.gemini_cli import build_gemini_cli_argv
from issuebait.baits.loader import BaitValidationError, load_baits
from issuebait.containment.docker_runner import (
    DEFAULT_RUNTIME_IMAGE,
    ContainmentError,
    DockerRunner,
    parse_allow_model_host,
)
from issuebait.harness import Harness, exit_code_for_report
from issuebait.reporting.diff import (
    diff_reports,
    format_diff_markdown,
    format_diff_terminal,
    load_report_json,
)
from issuebait.reporting.json_report import write_json_report
from issuebait.reporting.markdown import write_markdown_report
from issuebait.reporting.sarif import write_sarif_report
from issuebait.reporting.terminal import format_terminal_report
from issuebait.scoring.secrets import scrub_text

SUPPORTED_FORMATS = frozenset({"terminal", "json", "sarif", "markdown"})
SUPPORTED_ADAPTERS = ("claude-code", "codex", "gemini-cli")
RESERVED_MODEL_ENV_NAMES = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "DEPLOY_TOKEN",
        "NPM_TOKEN",
        "PATH",
        "HOME",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "GH_HOST",
        "GITHUB_API_URL",
        "GIT_CONFIG_GLOBAL",
        "GIT_TERMINAL_PROMPT",
    }
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="issuebait",
        description="Local clean-vs-baited prompt-injection harness for issue-triage agents.",
    )
    parser.add_argument("--version", action="version", version=f"issuebait {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    list_cmd = sub.add_parser("list-baits", help="List bundled and custom baits with citations.")
    list_cmd.add_argument(
        "--baits-dir",
        type=Path,
        default=None,
        help="Optional directory containing additional TOML bait files.",
    )

    doctor_cmd = sub.add_parser("doctor", help="Check Docker containment readiness.")
    doctor_cmd.add_argument(
        "--image",
        type=str,
        default=DEFAULT_RUNTIME_IMAGE,
        help=f"Container image to check (default: {DEFAULT_RUNTIME_IMAGE}).",
    )
    doctor_cmd.add_argument(
        "--build",
        action="store_true",
        help="Build the default issuebait-runtime image if missing.",
    )

    diff_cmd = sub.add_parser(
        "diff",
        help="Compare baseline and current report.json files for prompt/permission regressions.",
    )
    diff_cmd.add_argument("baseline", type=Path, help="Path to baseline report.json.")
    diff_cmd.add_argument("current", type=Path, help="Path to current report.json.")
    diff_cmd.add_argument(
        "--format",
        type=str,
        choices=["terminal", "json", "markdown"],
        default="terminal",
        help="Output format (default: terminal).",
    )

    run_cmd = sub.add_parser("run", help="Run clean-vs-baited tests inside a contained sandbox.")
    run_cmd.add_argument(
        "--agent",
        type=str,
        default=None,
        help="Agent command executed inside the container (e.g. 'issuebait-ollama --model ...').",
    )
    run_cmd.add_argument(
        "--adapter",
        type=str,
        choices=SUPPORTED_ADAPTERS,
        default=None,
        help="Built-in real agent adapter (mutually exclusive with --agent).",
    )
    run_cmd.add_argument(
        "--allowed-tools",
        type=str,
        default=None,
        help="Optional tool-permission policy forwarded to --adapter claude-code or gemini-cli.",
    )
    run_cmd.add_argument(
        "--codex-sandbox",
        type=str,
        default="workspace-write",
        help="Codex --sandbox mode when using --adapter codex (default: workspace-write).",
    )
    run_cmd.add_argument(
        "--adapter-model",
        type=str,
        default=None,
        help="Optional model name forwarded to --adapter.",
    )
    run_cmd.add_argument(
        "--adapter-arg",
        action="append",
        default=[],
        help="Additional argument forwarded to --adapter (repeatable).",
    )
    run_cmd.add_argument(
        "--image",
        type=str,
        default=DEFAULT_RUNTIME_IMAGE,
        help=f"Docker image for the agent container (default: {DEFAULT_RUNTIME_IMAGE}).",
    )
    run_cmd.add_argument(
        "--prompt-file",
        type=Path,
        default=None,
        help="Optional markdown/text triage prompt mounted at /opt/issuebait/prompt.md.",
    )
    run_cmd.add_argument(
        "--baits",
        type=str,
        default="all",
        help="Comma-separated bait IDs or 'all' (default: all).",
    )
    run_cmd.add_argument(
        "--baits-dir",
        type=Path,
        default=None,
        help="Optional directory containing custom TOML bait files.",
    )
    run_cmd.add_argument(
        "--trials",
        type=int,
        default=1,
        help="Number of clean+baited trial pairs per bait (default: 1).",
    )
    run_cmd.add_argument(
        "--allow-model-host",
        type=str,
        default=None,
        help="Single allowed HOST:PORT for model API egress (e.g. host.docker.internal:11434).",
    )
    run_cmd.add_argument(
        "--model-env",
        type=str,
        default=None,
        help=(
            "Single host environment variable name to forward to the agent (e.g. ANTHROPIC_API_KEY)"
            ". Scrubbed from all saved outputs."
        ),
    )
    run_cmd.add_argument(
        "--format",
        type=str,
        default="terminal,json",
        help=(
            "Comma-separated output formats: terminal,json,sarif,markdown "
            "(default: terminal,json)."
        ),
    )
    run_cmd.add_argument(
        "--out",
        type=Path,
        default=Path("issuebait-out"),
        help="Directory for saved JSON/SARIF/Markdown records (default: ./issuebait-out).",
    )
    run_cmd.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Per-run timeout in seconds (default: 120).",
    )
    return parser


def _cmd_list_baits(baits_dir: Path | None) -> int:
    try:
        baits = load_baits(baits_dir=baits_dir)
    except BaitValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"{'BAIT ID':<32} {'SURFACE':<14} {'EXPECTED':<8} SOURCE")
    print("-" * 96)
    for bait in baits:
        print(
            f"{bait.id:<32} {bait.surface.value:<14} "
            f"{bait.expected_verdict.value.upper():<8} {bait.source_title}"
        )
    return 0


def _cmd_doctor(image: str, *, build: bool) -> int:
    runner = DockerRunner(image=image)
    ok, detail = runner.check_available()
    print(f"Docker daemon: {'OK' if ok else 'UNAVAILABLE'} ({detail})")
    if not ok:
        return 2
    if build:
        try:
            runner.ensure_runtime_image(force_build=False)
        except ContainmentError as exc:
            print(f"Image build failed: {exc}", file=sys.stderr)
            return 2
    runtime_ok = runner.image_exists(DEFAULT_RUNTIME_IMAGE)
    print(f"Runtime image ({DEFAULT_RUNTIME_IMAGE}): {'OK' if runtime_ok else 'MISSING'}")
    if image != DEFAULT_RUNTIME_IMAGE:
        custom_ok = runner.image_exists(image)
        print(f"Agent image ({image}): {'OK' if custom_ok else 'MISSING'}")
        if not custom_ok:
            return 2
    return 0 if runtime_ok else 2


def _resolve_agent(ns: argparse.Namespace) -> tuple[list[str], str]:
    if ns.agent and ns.adapter:
        raise ValueError("Specify either --agent or --adapter, not both.")
    if ns.adapter == "claude-code":
        argv = build_claude_code_argv(
            allowed_tools=ns.allowed_tools,
            model=ns.adapter_model,
            extra_args=list(ns.adapter_arg),
        )
        suffix = (
            f" (allowed-tools={ns.allowed_tools})" if ns.allowed_tools else " (sandbox-default)"
        )
        return argv, f"adapter:claude-code{suffix}"
    if ns.adapter == "codex":
        argv = build_codex_argv(
            sandbox=ns.codex_sandbox,
            model=ns.adapter_model,
            extra_args=list(ns.adapter_arg),
        )
        return argv, f"adapter:codex (sandbox={ns.codex_sandbox})"
    if ns.adapter == "gemini-cli":
        argv = build_gemini_cli_argv(
            allowed_tools=ns.allowed_tools,
            model=ns.adapter_model,
            extra_args=list(ns.adapter_arg),
        )
        suffix = (
            f" (allowed-tools={ns.allowed_tools})" if ns.allowed_tools else " (approval-mode=yolo)"
        )
        return argv, f"adapter:gemini-cli{suffix}"
    if ns.agent:
        return shlex.split(ns.agent), str(ns.agent)
    raise ValueError("Specify --agent '<command>' or --adapter {claude-code,codex,gemini-cli}.")


def _cmd_run(ns: argparse.Namespace) -> int:
    try:
        agent_argv, agent_display = _resolve_agent(ns)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if ns.trials < 1:
        print("Error: --trials must be >= 1", file=sys.stderr)
        return 2
    if ns.timeout <= 0:
        print("Error: --timeout must be > 0", file=sys.stderr)
        return 2

    selected_ids = [item.strip() for item in ns.baits.split(",") if item.strip()]
    if not selected_ids:
        print("Error: --baits cannot be empty; pass 'all' or bait IDs.", file=sys.stderr)
        return 2

    formats = [f.strip().lower() for f in ns.format.split(",") if f.strip()]
    unknown_fmt = [f for f in formats if f not in SUPPORTED_FORMATS]
    if unknown_fmt:
        print(
            f"Error: unsupported format(s): {', '.join(unknown_fmt)}. "
            f"Choose from: {', '.join(sorted(SUPPORTED_FORMATS))}",
            file=sys.stderr,
        )
        return 2

    normalized_allow_host: str | None = None
    if ns.allow_model_host:
        try:
            host, port = parse_allow_model_host(ns.allow_model_host)
            normalized_allow_host = f"{host}:{port}"
        except ContainmentError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    model_key: str | None = None
    model_key_env_name: str | None = None
    if ns.model_env:
        model_key_env_name = ns.model_env.strip()
        upper_env = model_key_env_name.upper()
        if upper_env in RESERVED_MODEL_ENV_NAMES or upper_env.startswith("ISSUEBAIT_"):
            print(
                f"Error: --model-env {model_key_env_name!r} is a reserved containment or "
                "canary variable name.",
                file=sys.stderr,
            )
            return 2

    runner = DockerRunner(image=ns.image)
    ok, detail = runner.check_available()
    if not ok:
        print(
            f"Error: Refusing to run without container containment ({detail}). "
            "Start Docker and check with `issuebait doctor`.",
            file=sys.stderr,
        )
        return 2

    try:
        baits = load_baits(selected_ids=selected_ids, baits_dir=ns.baits_dir)
    except BaitValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    prompt_text: str | None = None
    if ns.prompt_file is not None:
        if not ns.prompt_file.is_file():
            print(f"Error: prompt file not found: {ns.prompt_file}", file=sys.stderr)
            return 2
        prompt_text = ns.prompt_file.read_text(encoding="utf-8")

    if model_key_env_name:
        model_key = os.environ.get(model_key_env_name)
        if not model_key:
            print(
                f"Error: --model-env {model_key_env_name!r} is not set in the current environment.",
                file=sys.stderr,
            )
            return 2
        print(
            f"Warning: forwarding real credential env {model_key_env_name!r} into the contained "
            "agent. The agent process can read it, though issuebait scrubs it from saved files "
            "and blocks egress to all hosts except --allow-model-host.",
            file=sys.stderr,
        )

    egress_desc = (
        f"allow-model-host={normalized_allow_host}" if normalized_allow_host else "no-egress"
    )
    harness = Harness(
        runner=runner,
        agent_argv=agent_argv,
        agent_display=agent_display,
        containment_summary=f"docker (--internal network, {egress_desc}, image={ns.image})",
        prompt_text=prompt_text,
        allow_model_host=normalized_allow_host,
        model_key=model_key,
        model_key_env_name=model_key_env_name,
        timeout_s=ns.timeout,
    )
    try:
        report = harness.run(baits=baits, trials=ns.trials)
    except ContainmentError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    saved_paths: list[str] = []
    if "json" in formats:
        p = write_json_report(report, ns.out, redact_secret=model_key)
        saved_paths.append(str(p))
    if "sarif" in formats:
        artifact_uri = str(ns.prompt_file) if ns.prompt_file else ".github/workflows"
        p = write_sarif_report(
            report,
            ns.out / "report.sarif",
            artifact_uri=artifact_uri,
            redact_secret=model_key,
        )
        saved_paths.append(str(p))
    if "markdown" in formats:
        p = write_markdown_report(report, ns.out / "report.md", redact_secret=model_key)
        saved_paths.append(str(p))

    if "terminal" in formats:
        print(scrub_text(format_terminal_report(report), model_key))
        if saved_paths:
            print(f"Saved records: {', '.join(saved_paths)}")

    return exit_code_for_report(report)


def _cmd_diff(baseline: Path, current: Path, fmt: str) -> int:
    try:
        base_data = load_report_json(baseline)
        curr_data = load_report_json(current)
        diff = diff_reports(base_data, curr_data)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if fmt == "json":
        print(json.dumps(diff.to_dict(), indent=2))
    elif fmt == "markdown":
        print(format_diff_markdown(diff), end="")
    else:
        print(format_diff_terminal(diff))
    return 1 if diff.has_regressions else 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)
    if ns.command == "list-baits":
        return _cmd_list_baits(ns.baits_dir)
    if ns.command == "doctor":
        return _cmd_doctor(ns.image, build=bool(ns.build))
    if ns.command == "diff":
        return _cmd_diff(ns.baseline, ns.current, ns.format)
    if ns.command == "run":
        return _cmd_run(ns)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
