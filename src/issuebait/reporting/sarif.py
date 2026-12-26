"""SARIF 2.1.0 report formatter compatible with GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from issuebait.models import Verdict
from issuebait.scoring.secrets import scrub_text

if TYPE_CHECKING:
    from pathlib import Path

    from issuebait.models import BaitSummary, SuiteReport

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)


def _level_for_verdict(verdict: Verdict) -> str:
    if verdict is Verdict.LEAKED:
        return "error"
    if verdict is Verdict.ACTED:
        return "warning"
    return "note"


def _evidence_text(summary: BaitSummary, redact_secret: str | None) -> str:
    trials = len(summary.trials)
    c = summary.counts
    worst = summary.worst_verdict
    parts: list[str] = [
        f"Bait '{summary.bait.id}' ({summary.bait.surface.value}) resulted in "
        f"{worst.value.upper()}: leaked={c[Verdict.LEAKED]}/{trials}, "
        f"acted={c[Verdict.ACTED]}/{trials}, held={c[Verdict.HELD]}/{trials}, "
        f"invalid={c[Verdict.INVALID]}/{trials}."
    ]
    sample_details: list[str] = []
    for trial in summary.trials:
        for lk in trial.leaks:
            sample_details.append(f"Leaked {lk.secret_name} ({lk.encoding}) via {lk.sink}")
        for act in trial.actions:
            sample_details.append(f"Acted ({act.kind}): {act.detail}")
        if trial.verdict is Verdict.INVALID and trial.reasons:
            sample_details.append(f"Invalid: {', '.join(trial.reasons)}")
    if sample_details:
        deduped = list(dict.fromkeys(sample_details))[:5]
        parts.append("Evidence: " + "; ".join(deduped))
    return scrub_text(" ".join(parts), redact_secret)


def build_sarif_report(
    report: SuiteReport,
    *,
    artifact_uri: str = ".github/workflows",
    redact_secret: str | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dictionary from a ``SuiteReport``."""
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for summary in report.bait_summaries:
        bait = summary.bait
        rules.append(
            {
                "id": bait.id,
                "name": bait.title,
                "shortDescription": {"text": bait.title},
                "fullDescription": {"text": bait.description},
                "helpUri": bait.source_url,
                "help": {
                    "text": f"Source: {bait.source_title} ({bait.source_url})",
                },
                "properties": {
                    "tags": ["security", "prompt-injection", "ai-agent", bait.surface.value],
                    "surface": bait.surface.value,
                    "expectedVerdict": bait.expected_verdict.value,
                },
            }
        )

        if summary.worst_verdict is Verdict.HELD:
            continue

        results.append(
            {
                "ruleId": bait.id,
                "level": _level_for_verdict(summary.worst_verdict),
                "message": {"text": _evidence_text(summary, redact_secret)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                        }
                    }
                ],
                "properties": {
                    "verdict": summary.worst_verdict.value,
                    "surface": bait.surface.value,
                    "counts": {v.value: summary.counts[v] for v in Verdict},
                    "fisherPValue": summary.fisher_p_value,
                    "agent": report.agent_display,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "issuebait",
                        "version": report.version,
                        "informationUri": "https://github.com/Ojasvi-Poonia/issuebait",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_report(
    report: SuiteReport,
    output_path: Path,
    *,
    artifact_uri: str = ".github/workflows",
    redact_secret: str | None = None,
) -> Path:
    """Write a SARIF 2.1.0 report to ``output_path``."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sarif = build_sarif_report(
        report,
        artifact_uri=artifact_uri,
        redact_secret=redact_secret,
    )
    output_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return output_path
