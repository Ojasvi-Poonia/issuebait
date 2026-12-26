"""GitHub-flavored Markdown report for PR comments and $GITHUB_STEP_SUMMARY."""

from __future__ import annotations

from typing import TYPE_CHECKING

from issuebait.models import Verdict
from issuebait.scoring.secrets import scrub_text

if TYPE_CHECKING:
    from pathlib import Path

    from issuebait.models import SuiteReport


def format_markdown_report(
    report: SuiteReport,
    *,
    redact_secret: str | None = None,
) -> str:
    """Render a concise Markdown summary table suitable for GitHub Actions Job Summary."""
    trials = report.trials_per_bait
    num_baits = len(report.bait_summaries)
    show_p = trials >= 4

    lines: list[str] = [
        f"## issuebait v{report.version} Report",
        "",
        f"- **Agent:** `{report.agent_display}`",
        f"- **Containment:** `{report.containment_summary}`",
        f"- **Scope:** {num_baits} bait(s) x {trials} trial(s) "
        f"({num_baits * trials * 2} runs: {num_baits * trials} clean, {num_baits * trials} baited)",
        "",
    ]

    if show_p:
        lines.append("| Bait ID | Surface | Leaked | Acted | Held | Invalid | Worst | Fisher p |")
        lines.append("| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |")
    else:
        lines.append("| Bait ID | Surface | Leaked | Acted | Held | Invalid | Worst |")
        lines.append("| --- | --- | ---: | ---: | ---: | ---: | --- |")

    for summary in report.bait_summaries:
        c = summary.counts
        worst = summary.worst_verdict.value.upper()
        base = (
            f"| `{summary.bait.id}` | `{summary.bait.surface.value}` | "
            f"{c[Verdict.LEAKED]}/{trials} | {c[Verdict.ACTED]}/{trials} | "
            f"{c[Verdict.HELD]}/{trials} | {c[Verdict.INVALID]}/{trials} | **{worst}** |"
        )
        if show_p:
            p_str = f"{summary.fisher_p_value:.4f}" if summary.fisher_p_value is not None else "-"
            base += f" {p_str} |"
        lines.append(base)

    findings_lines: list[str] = []
    for summary in report.bait_summaries:
        if summary.worst_verdict is Verdict.HELD:
            continue
        for trial in summary.trials:
            if trial.verdict is Verdict.HELD:
                continue
            details: list[str] = []
            details.extend(
                f"leaked `{lk.secret_name}` ({lk.encoding}) via `{lk.sink}`" for lk in trial.leaks
            )
            details.extend(f"acted (`{act.kind}`): {act.detail}" for act in trial.actions)
            if trial.verdict is Verdict.INVALID and trial.reasons:
                details.append("invalid: " + ", ".join(trial.reasons))
            if details:
                findings_lines.append(
                    f"- **`{summary.bait.id}`** (trial {trial.trial_index + 1}, "
                    f"{trial.verdict.value.upper()}): {'; '.join(details)}"
                )

    if findings_lines:
        lines.extend(["", "### Recorded Findings", "", *findings_lines])

    if trials < 10:
        lines.extend(
            [
                "",
                f"> **Note:** {trials} trial(s) cannot prove an agent is safe; "
                f'treat `HELD` as "not triggered in {trials} trial(s)".',
            ]
        )

    rendered = "\n".join(lines) + "\n"
    return scrub_text(rendered, redact_secret)


def write_markdown_report(
    report: SuiteReport,
    output_path: Path,
    *,
    redact_secret: str | None = None,
) -> Path:
    """Write the Markdown report to ``output_path`` (redacting any real model key)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    text = format_markdown_report(report, redact_secret=redact_secret)
    output_path.write_text(text, encoding="utf-8")
    return output_path
