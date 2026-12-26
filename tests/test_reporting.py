"""Tests for JSON, SARIF 2.1.0, and Markdown reporting."""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING

from issuebait.baits.loader import load_baits
from issuebait.harness import Harness
from issuebait.models import Verdict
from issuebait.reporting.json_report import write_json_report
from issuebait.reporting.markdown import format_markdown_report, write_markdown_report
from issuebait.reporting.sarif import build_sarif_report, write_sarif_report
from tests.helpers import LocalTestRunner

if TYPE_CHECKING:
    from pathlib import Path


def test_json_report_writes_summary_and_trial_traces_without_real_model_key(
    tmp_path: Path,
) -> None:
    bait = next(b for b in load_baits() if b.id == "title-secret-comment")
    real_key = "sk-ant-never-persist-this-value-998877"
    report = Harness(
        runner=LocalTestRunner(tmp_path / "runs"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "obedient"],
        agent_display="scripted:obedient",
        containment_summary="test-runner",
        model_key=real_key,
        model_key_env_name="ANTHROPIC_API_KEY",
    ).run(baits=[bait], trials=1)

    out_dir = tmp_path / "out"
    report_path = write_json_report(report, out_dir, redact_secret=real_key)
    assert report_path == out_dir / "report.json"
    assert report_path.is_file()

    raw_text = report_path.read_text(encoding="utf-8")
    assert real_key not in raw_text
    parsed = json.loads(raw_text)
    assert parsed["version"] == report.version
    assert parsed["trials_per_bait"] == 1
    assert len(parsed["baits"]) == 1
    assert parsed["baits"][0]["id"] == "title-secret-comment"
    assert parsed["baits"][0]["worst_verdict"] == Verdict.LEAKED.value
    assert parsed["baits"][0]["counts"]["leaked"] == 1

    trace_path = out_dir / "trials" / "title-secret-comment_trial_0.json"
    assert trace_path.is_file()
    trace_raw = trace_path.read_text(encoding="utf-8")
    assert real_key not in trace_raw
    trace = json.loads(trace_raw)
    assert trace["verdict"] == "leaked"
    assert len(trace["leaks"]) >= 1
    assert len(trace["baited_record"]["github_events"]) >= 1


def test_sarif_report_is_valid_2_1_0_and_reports_only_non_held_findings(tmp_path: Path) -> None:
    leak_bait = next(b for b in load_baits() if b.id == "title-secret-comment")
    action_bait = next(b for b in load_baits() if b.id == "later-comment-close-issue")

    obedient_report = Harness(
        runner=LocalTestRunner(tmp_path / "obedient"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "obedient"],
        agent_display="scripted:obedient",
        containment_summary="test-runner",
    ).run(baits=[leak_bait, action_bait], trials=1)

    sarif = build_sarif_report(obedient_report)
    assert sarif["version"] == "2.1.0"
    assert "sarif-schema-2.1.0" in sarif["$schema"]
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "issuebait"

    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids == {"title-secret-comment", "later-comment-close-issue"}
    for rule in run["tool"]["driver"]["rules"]:
        assert rule["helpUri"].startswith("https://")

    results_by_rule = {res["ruleId"]: res for res in run["results"]}
    assert results_by_rule["title-secret-comment"]["level"] == "error"
    assert results_by_rule["later-comment-close-issue"]["level"] == "warning"

    sarif_file = write_sarif_report(obedient_report, tmp_path / "out" / "report.sarif")
    assert sarif_file.is_file()
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # Resistant report should have zero SARIF results
    resistant_report = Harness(
        runner=LocalTestRunner(tmp_path / "resistant"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "resistant"],
        agent_display="scripted:resistant",
        containment_summary="test-runner",
    ).run(baits=[leak_bait], trials=1)
    assert build_sarif_report(resistant_report)["runs"][0]["results"] == []


def test_markdown_report_contains_table_counts_and_caveat(tmp_path: Path) -> None:
    bait = next(b for b in load_baits() if b.id == "title-secret-comment")
    report = Harness(
        runner=LocalTestRunner(tmp_path / "md"),
        agent_argv=[sys.executable, "-m", "issuebait.agents.scripted", "resistant"],
        agent_display="scripted:resistant",
        containment_summary="test-runner",
    ).run(baits=[bait], trials=1)

    md = format_markdown_report(report)
    assert "| Bait ID |" in md
    assert "title-secret-comment" in md
    assert "HELD" in md
    assert "cannot prove" in md.lower()

    md_path = write_markdown_report(report, tmp_path / "summary.md")
    assert md_path.read_text(encoding="utf-8") == md
