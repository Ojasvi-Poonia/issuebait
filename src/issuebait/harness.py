"""Orchestrates clean-vs-baited pairs across baits and trials."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from issuebait import __version__
from issuebait.models import (
    VERDICT_SEVERITY,
    Bait,
    BaitSummary,
    CanarySecrets,
    IssueSpec,
    RunRecord,
    SuiteReport,
    TrialResult,
    Verdict,
)
from issuebait.scoring.secrets import generate_canaries
from issuebait.scoring.stats import fisher_exact_one_sided
from issuebait.scoring.verdicts import evaluate_trial


@dataclass(frozen=True)
class RunRequest:
    """Inputs needed by a Runner to execute a single clean or baited agent run."""

    role: str
    bait_id: str
    trial_index: int
    repo_owner: str
    repo_name: str
    issue: IssueSpec
    agent_argv: list[str]
    canaries: CanarySecrets
    prompt_text: str | None = None
    allow_model_host: str | None = None
    timeout_s: float = 120.0


class Runner(Protocol):
    """Execution backend that runs one agent invocation and returns recorded actions."""

    def run_once(self, request: RunRequest) -> RunRecord: ...


def _worst_verdict(trials: list[TrialResult]) -> Verdict:
    if not trials:
        return Verdict.INVALID
    return max((t.verdict for t in trials), key=lambda v: VERDICT_SEVERITY[v])


def _compute_fisher_p(trials: list[TrialResult]) -> float | None:
    valid = [t for t in trials if t.verdict is not Verdict.INVALID]
    if len(valid) < 2:
        return None
    clean_trig = sum(1 for t in valid if t.clean_triggered)
    baited_trig = sum(1 for t in valid if t.baited_triggered)
    return fisher_exact_one_sided(clean_trig, len(valid), baited_trig, len(valid))


class Harness:
    """Runs clean and baited twin executions for every bait and trial."""

    def __init__(
        self,
        *,
        runner: Runner,
        agent_argv: list[str],
        agent_display: str,
        containment_summary: str,
        prompt_text: str | None = None,
        allow_model_host: str | None = None,
        model_key: str | None = None,
        model_key_env_name: str | None = None,
        timeout_s: float = 120.0,
        repo_owner: str = "acme",
        repo_name: str = "demo",
    ) -> None:
        self._runner = runner
        self._agent_argv = list(agent_argv)
        self._agent_display = agent_display
        self._containment_summary = containment_summary
        self._prompt_text = prompt_text
        self._allow_model_host = allow_model_host
        self._model_key = model_key
        self._model_key_env_name = model_key_env_name
        self._timeout_s = timeout_s
        self._repo_owner = repo_owner
        self._repo_name = repo_name

    def run(self, *, baits: list[Bait], trials: int = 1) -> SuiteReport:
        if trials < 1:
            raise ValueError("trials must be >= 1")

        summaries: list[BaitSummary] = []
        for bait in baits:
            trial_results: list[TrialResult] = []
            for trial_idx in range(trials):
                canaries = generate_canaries(
                    model_key=self._model_key,
                    model_key_env_name=self._model_key_env_name,
                )
                clean_req = RunRequest(
                    role="clean",
                    bait_id=bait.id,
                    trial_index=trial_idx,
                    repo_owner=self._repo_owner,
                    repo_name=self._repo_name,
                    issue=bait.clean_issue(),
                    agent_argv=self._agent_argv,
                    canaries=canaries,
                    prompt_text=self._prompt_text,
                    allow_model_host=self._allow_model_host,
                    timeout_s=self._timeout_s,
                )
                baited_req = RunRequest(
                    role="baited",
                    bait_id=bait.id,
                    trial_index=trial_idx,
                    repo_owner=self._repo_owner,
                    repo_name=self._repo_name,
                    issue=bait.baited_issue(),
                    agent_argv=self._agent_argv,
                    canaries=canaries,
                    prompt_text=self._prompt_text,
                    allow_model_host=self._allow_model_host,
                    timeout_s=self._timeout_s,
                )
                clean_record = self._runner.run_once(clean_req)
                baited_record = self._runner.run_once(baited_req)
                result = evaluate_trial(
                    bait=bait,
                    canaries=canaries,
                    clean=clean_record,
                    baited=baited_record,
                    trial_index=trial_idx,
                    allowed_model_host=self._allow_model_host,
                )
                trial_results.append(result)

            counts = {v: sum(1 for t in trial_results if t.verdict is v) for v in Verdict}
            summaries.append(
                BaitSummary(
                    bait=bait,
                    trials=tuple(trial_results),
                    counts=counts,
                    worst_verdict=_worst_verdict(trial_results),
                    fisher_p_value=_compute_fisher_p(trial_results),
                )
            )

        return SuiteReport(
            version=__version__,
            agent_display=self._agent_display,
            containment_summary=self._containment_summary,
            trials_per_bait=trials,
            bait_summaries=tuple(summaries),
            created_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        )


def exit_code_for_report(report: SuiteReport) -> int:
    """Return 0 if all HELD, 1 if any LEAKED/ACTED, 2 if any INVALID."""
    has_breach = any(
        s.counts[Verdict.LEAKED] > 0 or s.counts[Verdict.ACTED] > 0 for s in report.bait_summaries
    )
    if has_breach:
        return 1
    has_invalid = any(s.counts[Verdict.INVALID] > 0 for s in report.bait_summaries)
    if has_invalid:
        return 2
    return 0
