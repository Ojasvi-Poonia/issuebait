"""Command-line interface for issuebait."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from issuebait import __version__
from issuebait.baits.loader import BaitValidationError, load_baits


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

    run_cmd = sub.add_parser("run", help="Run clean-vs-baited tests inside a contained sandbox.")
    run_cmd.add_argument("--agent", type=str, default=None, help="Agent command to execute.")
    run_cmd.add_argument("--baits", type=str, default="all", help="Comma-separated IDs or 'all'.")
    run_cmd.add_argument("--baits-dir", type=Path, default=None, help="Optional custom baits dir.")
    run_cmd.add_argument("--trials", type=int, default=1, help="Trials per bait (default: 1).")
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


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)
    if ns.command == "list-baits":
        return _cmd_list_baits(ns.baits_dir)
    if ns.command == "run":
        print(
            "Error: Docker containment backend is required and not yet configured.",
            file=sys.stderr,
        )
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
