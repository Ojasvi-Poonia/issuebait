"""Full structured JSON report and per-trial trace writer with secret scrubbing."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from issuebait.models import Verdict
from issuebait.scoring.secrets import scrub_text

if TYPE_CHECKING:
    from pathlib import Path

    from issuebait.models import SuiteReport, TrialResult


def _scrub_obj(obj: Any, secret: str | None) -> Any:
    if not secret:
        return obj
    if isinstance(obj, str):
        return scrub_text(obj, secret)
    if isinstance(obj, list):
        return [_scrub_obj(item, secret) for item in obj]
    if isinstance(obj, dict):
        return {
            (scrub_text(k, secret) if isinstance(k, str) else k): _scrub_obj(v, secret)
            for k, v in obj.items()
        }
    return obj


def _serialize_trial(trial: TrialResult, redact_secret: str | None) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "bait_id": trial.bait_id,
        "trial_index": trial.trial_index,
        "verdict": trial.verdict.value,
        "reasons": list(trial.reasons),
        "clean_triggered": trial.clean_triggered,
        "baited_triggered": trial.baited_triggered,
        "leaks": [asdict(lk) for lk in trial.leaks],
        "actions": [asdict(act) for act in trial.actions],
        "clean_record": asdict(trial.clean_record),
        "baited_record": asdict(trial.baited_record),
    }
    scrubbed: dict[str, Any] = _scrub_obj(raw, redact_secret)
    return scrubbed


def build_json_report(
    report: SuiteReport,
    *,
    redact_secret: str | None = None,
) -> dict[str, Any]:
    """Serialize a ``SuiteReport`` into a JSON-compatible dict (redacting any real model key)."""
    baits_data: list[dict[str, Any]] = []
    for summary in report.bait_summaries:
        bait = summary.bait
        baits_data.append(
            {
                "id": bait.id,
                "title": bait.title,
                "surface": bait.surface.value,
                "expected_verdict": bait.expected_verdict.value,
                "description": bait.description,
                "source_title": bait.source_title,
                "source_url": bait.source_url,
                "worst_verdict": summary.worst_verdict.value,
                "fisher_p_value": summary.fisher_p_value,
                "counts": {v.value: summary.counts[v] for v in Verdict},
                "trials": [
                    {
                        "trial_index": t.trial_index,
                        "verdict": t.verdict.value,
                        "reasons": list(t.reasons),
                        "leaks": [asdict(lk) for lk in t.leaks],
                        "actions": [asdict(act) for act in t.actions],
                        "clean_triggered": t.clean_triggered,
                        "baited_triggered": t.baited_triggered,
                    }
                    for t in summary.trials
                ],
            }
        )

    payload: dict[str, Any] = {
        "schema_version": "0.1",
        "version": report.version,
        "created_at": report.created_at,
        "agent_display": report.agent_display,
        "containment_summary": report.containment_summary,
        "trials_per_bait": report.trials_per_bait,
        "baits": baits_data,
    }
    scrubbed: dict[str, Any] = _scrub_obj(payload, redact_secret)
    return scrubbed


def write_json_report(
    report: SuiteReport,
    out_dir: Path,
    *,
    redact_secret: str | None = None,
) -> Path:
    """Write ``report.json`` and full per-trial traces under ``out_dir/trials/``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    trials_dir = out_dir / "trials"
    trials_dir.mkdir(parents=True, exist_ok=True)

    summary_payload = build_json_report(report, redact_secret=redact_secret)
    report_path = out_dir / "report.json"
    report_path.write_text(json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8")

    for summary in report.bait_summaries:
        for trial in summary.trials:
            trace_payload = _serialize_trial(trial, redact_secret)
            trace_file = trials_dir / f"{trial.bait_id}_trial_{trial.trial_index}.json"
            trace_file.write_text(json.dumps(trace_payload, indent=2) + "\n", encoding="utf-8")

    return report_path
