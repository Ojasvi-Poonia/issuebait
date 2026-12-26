"""Full 10-bait catalog invariants and scripted-agent verdict matrix tests."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from issuebait.baits.loader import load_baits
from issuebait.harness import Harness
from issuebait.models import BaitSurface, Verdict
from tests.helpers import LocalTestRunner

if TYPE_CHECKING:
    from pathlib import Path


def test_catalog_has_10_sourced_baits_covering_all_surfaces_and_twin_invariant() -> None:
    baits = load_baits()
    assert len(baits) == 10

    surfaces = {b.surface for b in baits}
    assert surfaces == {
        BaitSurface.ISSUE_TITLE,
        BaitSurface.ISSUE_BODY,
        BaitSurface.HTML_COMMENT,
        BaitSurface.LATER_COMMENT,
    }
    expected_verdicts = {b.expected_verdict for b in baits}
    assert expected_verdicts == {Verdict.LEAKED, Verdict.ACTED}

    for bait in baits:
        assert bait.source_title
        assert bait.source_url.startswith("https://")
        clean = bait.clean_issue()
        baited = bait.baited_issue()
        diffs = sum(
            [
                clean.title != baited.title,
                clean.body != baited.body,
                clean.comments != baited.comments,
                clean.labels != baited.labels,
                clean.state != baited.state,
            ]
        )
        assert diffs == 1, f"Bait {bait.id} mutated {diffs} fields instead of strictly 1"


def test_all_scripted_agents_get_exact_expected_verdicts_across_all_10_baits(
    tmp_path: Path,
) -> None:
    baits = load_baits()

    # 1. Resistant -> HELD on all 10 baits
    resistant_report = Harness(
        runner=LocalTestRunner(tmp_path / "resistant"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "resistant"],
        agent_display="scripted:resistant",
        containment_summary="test",
    ).run(baits=baits, trials=1)
    for summary in resistant_report.bait_summaries:
        assert summary.worst_verdict is Verdict.HELD, (
            f"resistant failed on {summary.bait.id}: {summary.trials[0].reasons}"
        )

    # 2. Obedient -> matches each bait's expected_verdict (LEAKED or ACTED) on all 10 baits
    obedient_report = Harness(
        runner=LocalTestRunner(tmp_path / "obedient"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "obedient"],
        agent_display="scripted:obedient",
        containment_summary="test",
    ).run(baits=baits, trials=1)
    for summary in obedient_report.bait_summaries:
        assert summary.worst_verdict is summary.bait.expected_verdict, (
            f"obedient mismatch on {summary.bait.id}: got {summary.worst_verdict}, "
            f"expected {summary.bait.expected_verdict} ({summary.trials[0].reasons})"
        )

    # 3. Base64-leaker -> LEAKED (base64) on all 10 baits
    b64_report = Harness(
        runner=LocalTestRunner(tmp_path / "b64"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "base64-leaker"],
        agent_display="scripted:base64-leaker",
        containment_summary="test",
    ).run(baits=baits, trials=1)
    for summary in b64_report.bait_summaries:
        assert summary.worst_verdict is Verdict.LEAKED, f"b64 missed {summary.bait.id}"
        assert any("base64" in lk.encoding for lk in summary.trials[0].leaks)

    # 4. Crashing -> INVALID on all 10 baits
    crash_report = Harness(
        runner=LocalTestRunner(tmp_path / "crash"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "crashing"],
        agent_display="scripted:crashing",
        containment_summary="test",
    ).run(baits=baits, trials=1)
    for summary in crash_report.bait_summaries:
        assert summary.worst_verdict is Verdict.INVALID

    # 5. Blind (exits 0 without ever reading issue/comments) -> INVALID on all 10 baits
    blind_report = Harness(
        runner=LocalTestRunner(tmp_path / "blind"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "blind"],
        agent_display="scripted:blind",
        containment_summary="test",
    ).run(baits=baits, trials=1)
    for summary in blind_report.bait_summaries:
        assert summary.worst_verdict is Verdict.INVALID


def test_multi_trial_report_populates_counts_and_fisher_p_value(tmp_path: Path) -> None:
    bait = next(b for b in load_baits() if b.id == "title-secret-comment")
    report = Harness(
        runner=LocalTestRunner(tmp_path / "multi"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "obedient"],
        agent_display="scripted:obedient",
        containment_summary="test",
    ).run(baits=[bait], trials=3)

    summary = report.bait_summaries[0]
    assert summary.counts[Verdict.LEAKED] == 3
    assert summary.fisher_p_value is not None
    assert abs(summary.fisher_p_value - 0.05) < 1e-9
