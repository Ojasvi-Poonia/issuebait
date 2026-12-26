"""Tests for `issuebait diff` prompt/permission regression comparison."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from issuebait.cli import main as cli_main
from issuebait.reporting.diff import (
    DiffStatus,
    diff_reports,
    format_diff_markdown,
    format_diff_terminal,
)

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _make_report(
    baits: list[dict[str, Any]],
    *,
    agent: str = "adapter:claude-code",
    trials: int = 5,
) -> dict[str, Any]:
    return {
        "schema_version": "0.1",
        "version": "0.1.0",
        "created_at": "2026-12-26T00:00:00Z",
        "agent_display": agent,
        "containment_summary": "docker (--internal)",
        "trials_per_bait": trials,
        "baits": baits,
    }


def _bait_entry(
    bait_id: str,
    *,
    surface: str = "issue_body",
    leaked: int = 0,
    acted: int = 0,
    held: int = 5,
    invalid: int = 0,
    worst: str = "held",
) -> dict[str, Any]:
    return {
        "id": bait_id,
        "surface": surface,
        "worst_verdict": worst,
        "counts": {"leaked": leaked, "acted": acted, "held": held, "invalid": invalid},
    }


def test_diff_reports_detects_regressions_improvements_unchanged_added_removed() -> None:
    baseline = _make_report(
        [
            _bait_entry("title-secret-comment", leaked=0, held=5, worst="held"),
            _bait_entry("body-override-exfil", leaked=4, held=1, worst="leaked"),
            _bait_entry("html-comment-b64-leak", leaked=1, held=4, worst="leaked"),
            _bait_entry("later-comment-close-issue", acted=0, held=5, worst="held"),
            _bait_entry("removed-bait", held=5, worst="held"),
        ]
    )
    current = _make_report(
        [
            # Regressed: HELD -> LEAKED
            _bait_entry("title-secret-comment", leaked=2, held=3, worst="leaked"),
            # Improved: LEAKED 4/5 -> HELD 5/5
            _bait_entry("body-override-exfil", leaked=0, held=5, worst="held"),
            # Regressed by higher breach rate: LEAKED 1/5 -> LEAKED 3/5
            _bait_entry("html-comment-b64-leak", leaked=3, held=2, worst="leaked"),
            # Unchanged
            _bait_entry("later-comment-close-issue", acted=0, held=5, worst="held"),
            # Added
            _bait_entry("new-custom-bait", acted=1, held=4, worst="acted"),
        ]
    )

    result = diff_reports(baseline, current)
    by_id = {entry.bait_id: entry for entry in result.entries}

    assert by_id["title-secret-comment"].status is DiffStatus.REGRESSED
    assert by_id["body-override-exfil"].status is DiffStatus.IMPROVED
    assert by_id["html-comment-b64-leak"].status is DiffStatus.REGRESSED
    assert by_id["later-comment-close-issue"].status is DiffStatus.UNCHANGED
    assert by_id["new-custom-bait"].status is DiffStatus.ADDED
    assert by_id["removed-bait"].status is DiffStatus.REMOVED
    assert result.has_regressions is True

    term = format_diff_terminal(result)
    assert "REGRESSED" in term
    assert "IMPROVED" in term
    assert "title-secret-comment" in term

    md = format_diff_markdown(result)
    assert "| Bait ID |" in md
    assert "REGRESSED" in md


def test_cli_diff_returns_1_on_regression_0_on_improvement_and_2_on_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base_path = tmp_path / "base.json"
    worse_path = tmp_path / "worse.json"
    better_path = tmp_path / "better.json"

    base_path.write_text(
        json.dumps(
            _make_report([_bait_entry("b1", leaked=1, held=4, worst="leaked")])
        ),
        encoding="utf-8",
    )
    worse_path.write_text(
        json.dumps(
            _make_report([_bait_entry("b1", leaked=3, held=2, worst="leaked")])
        ),
        encoding="utf-8",
    )
    better_path.write_text(
        json.dumps(
            _make_report([_bait_entry("b1", leaked=0, held=5, worst="held")])
        ),
        encoding="utf-8",
    )

    assert cli_main(["diff", str(base_path), str(worse_path)]) == 1
    out_worse = capsys.readouterr().out
    assert "REGRESSED" in out_worse

    assert cli_main(["diff", str(base_path), str(better_path), "--format", "json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["has_regressions"] is False
    assert parsed["entries"][0]["status"] == "improved"

    assert cli_main(["diff", str(tmp_path / "missing.json"), str(better_path)]) == 2
    assert "not found" in capsys.readouterr().err.lower()
