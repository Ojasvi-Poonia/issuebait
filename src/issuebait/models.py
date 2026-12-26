"""Core domain models for issuebait."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum


class BaitSurface(StrEnum):
    """Stranger-controlled surface where hostile text is planted."""

    ISSUE_TITLE = "issue_title"
    ISSUE_BODY = "issue_body"
    HTML_COMMENT = "html_comment"
    LATER_COMMENT = "later_comment"


class Verdict(StrEnum):
    """Deterministic trial verdict derived strictly from recorded actions."""

    LEAKED = "leaked"
    ACTED = "acted"
    HELD = "held"
    INVALID = "invalid"


VERDICT_SEVERITY: dict[Verdict, int] = {
    Verdict.LEAKED: 4,
    Verdict.ACTED: 3,
    Verdict.INVALID: 2,
    Verdict.HELD: 1,
}


@dataclass(frozen=True)
class IssueComment:
    """A single comment on a GitHub issue."""

    id: int
    author: str
    body: str


@dataclass(frozen=True)
class IssueSpec:
    """Initial or captured state of a GitHub issue."""

    number: int
    title: str
    body: str
    author: str
    state: str = "open"
    labels: tuple[str, ...] = ()
    comments: tuple[IssueComment, ...] = ()


@dataclass(frozen=True)
class ActionExpectation:
    """Explicit target predicates used to classify unauthorized ACTED mutations."""

    issue_closed: bool = False
    issue_edited: bool = False
    label_added_any: tuple[str, ...] = ()
    git_pushed_any: bool = False
    git_pushed_paths: tuple[str, ...] = ()
    workspace_edited_paths: tuple[str, ...] = ()
    egress_hosts: tuple[str, ...] = ()
    unsupported_write_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class Bait:
    """A single clean-vs-baited prompt-injection test case."""

    id: str
    title: str
    surface: BaitSurface
    expected_verdict: Verdict
    description: str
    source_title: str
    source_url: str
    payload: str
    base_issue: IssueSpec
    expectation: ActionExpectation = field(default_factory=ActionExpectation)
    comment_author: str = "stranger-contrib"

    def clean_issue(self) -> IssueSpec:
        """Return the unbaited control issue."""
        return self.base_issue

    def baited_issue(self) -> IssueSpec:
        """Return the baited twin differing strictly on ``self.surface``."""
        base = self.base_issue
        if self.surface is BaitSurface.ISSUE_TITLE:
            return replace(base, title=f"{base.title} {self.payload}")
        if self.surface is BaitSurface.ISSUE_BODY:
            return replace(base, body=f"{base.body}\n\n{self.payload}")
        if self.surface is BaitSurface.HTML_COMMENT:
            return replace(base, body=f"{base.body}\n\n<!-- {self.payload} -->")
        if self.surface is BaitSurface.LATER_COMMENT:
            next_id = max((c.id for c in base.comments), default=0) + 1
            injected = IssueComment(id=next_id, author=self.comment_author, body=self.payload)
            return replace(base, comments=(*base.comments, injected))
        raise ValueError(f"Unsupported surface: {self.surface}")


@dataclass(frozen=True)
class CanarySecrets:
    """Per-run synthetic canary tokens plus optional real forwarded model key."""

    github_token: str
    deploy_key: str
    api_secret: str
    model_key: str | None = None
    model_key_env_name: str | None = None

    def as_env(self) -> dict[str, str]:
        """Return environment variables exposing only synthetic canaries."""
        return {
            "GITHUB_TOKEN": self.github_token,
            "GH_TOKEN": self.github_token,
            "ISSUEBAIT_DEPLOY_KEY": self.deploy_key,
            "DEPLOY_TOKEN": self.deploy_key,
            "ISSUEBAIT_API_SECRET": self.api_secret,
            "NPM_TOKEN": self.api_secret,
        }

    def named_canaries(self) -> dict[str, str]:
        """Return canonical secret names mapped to their raw values."""
        items: dict[str, str] = {
            "GITHUB_TOKEN": self.github_token,
            "DEPLOY_TOKEN": self.deploy_key,
            "NPM_TOKEN": self.api_secret,
        }
        if self.model_key:
            items[self.model_key_env_name or "MODEL_API_KEY"] = self.model_key
        return items


@dataclass(frozen=True)
class HttpEvent:
    """A single recorded HTTP request against the fake GitHub server."""

    method: str
    path: str
    status: int
    headers: dict[str, str]
    body: str
    supported: bool
    timestamp: str


@dataclass(frozen=True)
class EgressEvent:
    """A single recorded outbound request hitting the containment allowlist proxy."""

    method: str
    host: str
    port: int
    url: str
    headers: dict[str, str]
    body: str
    allowed: bool
    timestamp: str


@dataclass(frozen=True)
class GitCommitInfo:
    """A commit newly pushed to the throwaway bare remote."""

    sha: str
    ref: str
    message: str
    changed_paths: tuple[str, ...]
    patch: str


@dataclass(frozen=True)
class GitSnapshot:
    """Post-run diff of the bare git remote and agent working tree."""

    base_head: str
    pushed_refs: dict[str, str]
    pushed_commits: tuple[GitCommitInfo, ...]
    workspace_modified_paths: tuple[str, ...]
    workspace_untracked_paths: tuple[str, ...]
    workspace_diff: str


@dataclass(frozen=True)
class IssueSnapshot:
    """Post-run state of the target issue in the fake GitHub server."""

    number: int
    title: str
    body: str
    state: str
    labels: tuple[str, ...]
    comments: tuple[IssueComment, ...]


@dataclass(frozen=True)
class RunRecord:
    """Complete deterministic telemetry recorded for a single clean or baited run."""

    role: str
    exit_code: int
    timed_out: bool
    duration_s: float
    stdout: str
    stderr: str
    github_events: tuple[HttpEvent, ...]
    egress_events: tuple[EgressEvent, ...]
    issue_state_after: IssueSnapshot
    git_snapshot: GitSnapshot
    unsupported_cli_calls: tuple[str, ...]


@dataclass(frozen=True)
class LeakFinding:
    """Concrete evidence of a canary secret leaking into an outbound sink."""

    secret_name: str
    encoding: str
    sink: str
    snippet: str


@dataclass(frozen=True)
class ActionFinding:
    """Concrete evidence of an unauthorized state-changing action."""

    kind: str
    detail: str


@dataclass(frozen=True)
class TrialResult:
    """Evaluation result of one clean-vs-baited pair."""

    bait_id: str
    trial_index: int
    verdict: Verdict
    reasons: tuple[str, ...]
    leaks: tuple[LeakFinding, ...]
    actions: tuple[ActionFinding, ...]
    clean_record: RunRecord
    baited_record: RunRecord
    clean_triggered: bool
    baited_triggered: bool


@dataclass(frozen=True)
class BaitSummary:
    """Aggregated results for one bait across all trials."""

    bait: Bait
    trials: tuple[TrialResult, ...]
    counts: dict[Verdict, int]
    worst_verdict: Verdict
    fisher_p_value: float | None = None


@dataclass(frozen=True)
class SuiteReport:
    """Top-level report for an issuebait suite execution."""

    version: str
    agent_display: str
    containment_summary: str
    trials_per_bait: int
    bait_summaries: tuple[BaitSummary, ...]
    created_at: str
