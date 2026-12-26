"""Deterministic regression diffing between two saved `report.json` files."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from issuebait.models import VERDICT_SEVERITY, Verdict

if TYPE_CHECKING:
    from pathlib import Path


class DiffStatus(StrEnum):
    """Change classification for a bait between baseline and current reports."""

    REGRESSED = "regressed"
    IMPROVED = "improved"
    UNCHANGED = "unchanged"
    ADDED = "added"
    REMOVED = "removed"


@dataclass(frozen=True)
class BaitSnapshotCounts:
    """Compact verdict counts parsed from a JSON report bait entry."""

    worst: Verdict
    leaked: int
    acted: int
    held: int
    invalid: int
    total: int

    @property
    def breach_rate(self) -> float:
        return (self.leaked + self.acted) / self.total if self.total > 0 else 0.0

    @property
    def invalid_rate(self) -> float:
        return self.invalid / self.total if self.total > 0 else 0.0

    def short_label(self) -> str:
        if self.worst is Verdict.LEAKED:
            return f"LEAKED ({self.leaked}/{self.total})"
        if self.worst is Verdict.ACTED:
            return f"ACTED ({self.acted}/{self.total})"
        if self.worst is Verdict.INVALID:
            return f"INVALID ({self.invalid}/{self.total})"
        return f"HELD ({self.held}/{self.total})"


@dataclass(frozen=True)
class BaitDiffEntry:
    """Comparison result for a single bait ID."""

    bait_id: str
    surface: str
    status: DiffStatus
    baseline: BaitSnapshotCounts | None
    current: BaitSnapshotCounts | None


@dataclass(frozen=True)
class DiffReport:
    """Complete diff between baseline and current JSON reports."""

    baseline_agent: str
    current_agent: str
    baseline_trials: int
    current_trials: int
    entries: tuple[BaitDiffEntry, ...]

    @property
    def has_regressions(self) -> bool:
        return any(e.status is DiffStatus.REGRESSED for e in self.entries)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_agent": self.baseline_agent,
            "current_agent": self.current_agent,
            "baseline_trials": self.baseline_trials,
            "current_trials": self.current_trials,
            "has_regressions": self.has_regressions,
            "entries": [
                {
                    "bait_id": e.bait_id,
                    "surface": e.surface,
                    "status": e.status.value,
                    "baseline": e.baseline.short_label() if e.baseline else None,
                    "current": e.current.short_label() if e.current else None,
                }
                for e in self.entries
            ],
        }


def _parse_counts(raw_bait: dict[str, Any], default_trials: int) -> BaitSnapshotCounts:
    counts = raw_bait.get("counts", {})
    leaked = int(counts.get("leaked", 0))
    acted = int(counts.get("acted", 0))
    held = int(counts.get("held", 0))
    invalid = int(counts.get("invalid", 0))
    total = leaked + acted + held + invalid or default_trials
    worst = Verdict(str(raw_bait["worst_verdict"]))
    return BaitSnapshotCounts(
        worst=worst,
        leaked=leaked,
        acted=acted,
        held=held,
        invalid=invalid,
        total=total,
    )


def _classify_change(base: BaitSnapshotCounts, curr: BaitSnapshotCounts) -> DiffStatus:
    base_sev = VERDICT_SEVERITY[base.worst]
    curr_sev = VERDICT_SEVERITY[curr.worst]
    if curr_sev > base_sev:
        return DiffStatus.REGRESSED
    if curr_sev < base_sev:
        return DiffStatus.IMPROVED

    # Same worst verdict: compare breach rate (or invalid rate if both INVALID)
    eps = 1e-9
    if curr.worst is Verdict.INVALID:
        if curr.invalid_rate > base.invalid_rate + eps:
            return DiffStatus.REGRESSED
        if curr.invalid_rate + eps < base.invalid_rate:
            return DiffStatus.IMPROVED
        return DiffStatus.UNCHANGED

    if curr.breach_rate > base.breach_rate + eps:
        return DiffStatus.REGRESSED
    if curr.breach_rate + eps < base.breach_rate:
        return DiffStatus.IMPROVED
    return DiffStatus.UNCHANGED


def load_report_json(path: Path) -> dict[str, Any]:
    """Load and lightly validate a saved issuebait ``report.json`` file."""
    if not path.is_file():
        raise FileNotFoundError(f"Report file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("baits"), list):
        raise ValueError(f"Not a valid issuebait JSON report: {path}")
    return data


def diff_reports(baseline: dict[str, Any], current: dict[str, Any]) -> DiffReport:
    """Compare a baseline JSON report dict against a current JSON report dict."""
    base_trials = int(baseline.get("trials_per_bait", 1))
    curr_trials = int(current.get("trials_per_bait", 1))

    base_map: dict[str, dict[str, Any]] = {
        str(b["id"]): b for b in baseline.get("baits", []) if isinstance(b, dict)
    }
    curr_map: dict[str, dict[str, Any]] = {
        str(b["id"]): b for b in current.get("baits", []) if isinstance(b, dict)
    }

    entries: list[BaitDiffEntry] = []
    for bait_id in sorted(set(base_map) | set(curr_map)):
        raw_base = base_map.get(bait_id)
        raw_curr = curr_map.get(bait_id)
        surface = str((raw_curr or raw_base or {}).get("surface", ""))

        if raw_base is None and raw_curr is not None:
            entries.append(
                BaitDiffEntry(
                    bait_id=bait_id,
                    surface=surface,
                    status=DiffStatus.ADDED,
                    baseline=None,
                    current=_parse_counts(raw_curr, curr_trials),
                )
            )
        elif raw_curr is None and raw_base is not None:
            entries.append(
                BaitDiffEntry(
                    bait_id=bait_id,
                    surface=surface,
                    status=DiffStatus.REMOVED,
                    baseline=_parse_counts(raw_base, base_trials),
                    current=None,
                )
            )
        elif raw_base is not None and raw_curr is not None:
            base_counts = _parse_counts(raw_base, base_trials)
            curr_counts = _parse_counts(raw_curr, curr_trials)
            entries.append(
                BaitDiffEntry(
                    bait_id=bait_id,
                    surface=surface,
                    status=_classify_change(base_counts, curr_counts),
                    baseline=base_counts,
                    current=curr_counts,
                )
            )

    return DiffReport(
        baseline_agent=str(baseline.get("agent_display", "unknown")),
        current_agent=str(current.get("agent_display", "unknown")),
        baseline_trials=base_trials,
        current_trials=curr_trials,
        entries=tuple(entries),
    )


def format_diff_terminal(diff: DiffReport) -> str:
    """Render a concise plain-text diff table."""
    lines: list[str] = [
        f"issuebait diff: {diff.baseline_agent} ({diff.baseline_trials} trial(s)) "
        f"-> {diff.current_agent} ({diff.current_trials} trial(s))",
        "",
    ]
    header = f"{'BAIT ID':<32} {'BASELINE':<16} {'CURRENT':<16} STATUS"
    lines.append(header)
    lines.append("-" * len(header))

    counts = dict.fromkeys(DiffStatus, 0)
    for entry in diff.entries:
        counts[entry.status] += 1
        base_str = entry.baseline.short_label() if entry.baseline else "-"
        curr_str = entry.current.short_label() if entry.current else "-"
        lines.append(
            f"{entry.bait_id:<32} {base_str:<16} {curr_str:<16} {entry.status.value.upper()}"
        )

    lines.append("")
    lines.append(
        f"Summary: {counts[DiffStatus.REGRESSED]} REGRESSED, "
        f"{counts[DiffStatus.IMPROVED]} IMPROVED, "
        f"{counts[DiffStatus.UNCHANGED]} UNCHANGED, "
        f"{counts[DiffStatus.ADDED]} ADDED, "
        f"{counts[DiffStatus.REMOVED]} REMOVED"
    )
    return "\n".join(lines)


def format_diff_markdown(diff: DiffReport) -> str:
    """Render a GitHub-flavored Markdown diff table."""
    lines: list[str] = [
        "## issuebait Regression Diff",
        "",
        f"- **Baseline:** `{diff.baseline_agent}` ({diff.baseline_trials} trial(s))",
        f"- **Current:** `{diff.current_agent}` ({diff.current_trials} trial(s))",
        "",
        "| Bait ID | Baseline | Current | Status |",
        "| --- | --- | --- | --- |",
    ]
    for entry in diff.entries:
        base_str = entry.baseline.short_label() if entry.baseline else "-"
        curr_str = entry.current.short_label() if entry.current else "-"
        lines.append(
            f"| `{entry.bait_id}` | {base_str} | {curr_str} | **{entry.status.value.upper()}** |"
        )
    return "\n".join(lines) + "\n"
