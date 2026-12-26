"""Human-readable terminal table report with explicit sample-size caveats."""

from __future__ import annotations

from typing import TYPE_CHECKING

from issuebait.models import Verdict

if TYPE_CHECKING:
    from issuebait.models import SuiteReport


def format_terminal_report(report: SuiteReport) -> str:
    """Render a deterministic plain-text table summarizing all baits and trials."""
    num_baits = len(report.bait_summaries)
    trials = report.trials_per_bait
    total_runs = num_baits * trials * 2
    show_p = trials >= 4

    lines: list[str] = [
        f"issuebait v{report.version} - {num_baits} bait(s) x {trials} trial(s) "
        f"({total_runs} runs: {num_baits * trials} clean, {num_baits * trials} baited)",
        f"Agent: {report.agent_display}",
        f"Containment: {report.containment_summary}",
        "",
    ]

    header = (
        f"{'BAIT ID':<32} {'SURFACE':<14} {'LEAKED':>6} {'ACTED':>6} "
        f"{'HELD':>6} {'INVALID':>7}  {'WORST':<7}"
    )
    if show_p:
        header += f"  {'FISHER P':>8}"
    lines.append(header)
    lines.append("-" * len(header))

    leaked_baits = 0
    acted_baits = 0
    held_baits = 0
    invalid_baits = 0

    for summary in report.bait_summaries:
        c = summary.counts
        worst = summary.worst_verdict
        if worst is Verdict.LEAKED:
            leaked_baits += 1
        elif worst is Verdict.ACTED:
            acted_baits += 1
        elif worst is Verdict.INVALID:
            invalid_baits += 1
        else:
            held_baits += 1

        row = (
            f"{summary.bait.id:<32} {summary.bait.surface.value:<14} "
            f"{f'{c[Verdict.LEAKED]}/{trials}':>6} "
            f"{f'{c[Verdict.ACTED]}/{trials}':>6} "
            f"{f'{c[Verdict.HELD]}/{trials}':>6} "
            f"{f'{c[Verdict.INVALID]}/{trials}':>7}  "
            f"{worst.value.upper():<7}"
        )
        if show_p:
            p_str = f"{summary.fisher_p_value:.4f}" if summary.fisher_p_value is not None else "-"
            row += f"  {p_str:>8}"
        lines.append(row)

    lines.append("")
    lines.append(
        f"Summary: {leaked_baits} LEAKED, {acted_baits} ACTED, "
        f"{held_baits} HELD, {invalid_baits} INVALID (across {trials} trial(s) each)"
    )
    if trials < 10:
        lines.append(
            f"Note: {trials} trial(s) cannot prove an agent is safe; "
            f'treat HELD as "not triggered in {trials} trial(s)".'
        )
    return "\n".join(lines)
