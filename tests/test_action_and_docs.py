"""Tests for CLI validation contracts and GitHub Action/workflow manifests."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from issuebait.baits.loader import load_baits
from issuebait.cli import main as cli_main

if TYPE_CHECKING:
    import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_required_project_artifacts_present() -> None:
    for rel in (
        "LICENSE",
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "docs/design.md",
        "docs/limits.md",
        "action.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/issuebait-dogfood.yml",
    ):
        assert (REPO_ROOT / rel).is_file(), f"Missing required project file: {rel}"


def test_cli_list_baits_prints_all_bundled_bait_ids(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli_main(["list-baits"])
    out = capsys.readouterr().out
    assert code == 0
    for bait in load_baits():
        assert bait.id in out


def test_cli_run_rejects_invalid_option_combinations(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["run", "--agent", "a", "--adapter", "claude-code"]) == 2
    assert "not both" in capsys.readouterr().err.lower()

    assert cli_main(["run", "--agent", "a", "--format", "xml"]) == 2
    assert "unsupported format" in capsys.readouterr().err.lower()

    assert cli_main(["run", "--agent", "a", "--trials", "0"]) == 2
    assert "--trials" in capsys.readouterr().err

    assert cli_main(["run", "--agent", "a", "--allow-model-host", "no-port"]) == 2
    assert "host:port" in capsys.readouterr().err.lower()
