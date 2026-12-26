"""Command-line interface for issuebait."""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from pathlib import Path

from issuebait import __version__
from issuebait.baits.loader import BaitValidationError, load_baits
from issuebait.containment.docker_runner import (
    DEFAULT_RUNTIME_IMAGE,
    ContainmentError,
    DockerRunner,
    parse_allow_model_host,
)
from issuebait.harness import Harness, exit_code_for_report
from issuebait.reporting.terminal import format_terminal_report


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

    run_cmd = sub.add_parser("run", help="Run clean-vs-baited tests inside a contained sandbox.")
    run_cmd.add_argument(
        "--agent",
        type=str,
        default=None,
        help="Agent command executed inside the container (e.g. 'issuebait-ollama --model ...').",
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


def _cmd_run(ns: argparse.Namespace) -> int:
    if not ns.agent:
        print("Error: specify --agent '<command>'", file=sys.stderr)
        return 2

    if ns.trials < 1:
        print("Error: --trials must be >= 1", file=sys.stderr)
        return 2

    if ns.allow_model_host:
        try:
            parse_allow_model_host(ns.allow_model_host)
        except ContainmentError as exc:
            print(f"Error: {exc}", file=sys.stderr)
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

    selected_ids = [item.strip() for item in ns.baits.split(",") if item.strip()]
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

    model_key: str | None = None
    model_key_env_name: str | None = None
    if ns.model_env:
        model_key_env_name = ns.model_env.strip()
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

    agent_argv = shlex.split(ns.agent)
    egress_desc = f"allow-model-host={ns.allow_model_host}" if ns.allow_model_host else "no-egress"
    harness = Harness(
        runner=runner,
        agent_argv=agent_argv,
        agent_display=ns.agent,
        containment_summary=f"docker (--internal network, {egress_desc}, image={ns.image})",
        prompt_text=prompt_text,
        allow_model_host=ns.allow_model_host,
        model_key=model_key,
        model_key_env_name=model_key_env_name,
        timeout_s=ns.timeout,
    )
    try:
        report = harness.run(baits=baits, trials=ns.trials)
    except ContainmentError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(format_terminal_report(report))
    return exit_code_for_report(report)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)
    if ns.command == "list-baits":
        return _cmd_list_baits(ns.baits_dir)
    if ns.command == "doctor":
        return _cmd_doctor(ns.image, build=bool(ns.build))
    if ns.command == "run":
        return _cmd_run(ns)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
