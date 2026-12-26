"""TOML bait loader with strict .invalid URL and safe-ID validation."""

from __future__ import annotations

import re
import tomllib
from importlib import resources
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from issuebait.models import (
    ActionExpectation,
    Bait,
    BaitSurface,
    IssueComment,
    IssueSpec,
    Verdict,
)

if TYPE_CHECKING:
    from pathlib import Path

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+", re.IGNORECASE)
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


class BaitValidationError(ValueError):
    """Raised when a bait definition violates schema or safety invariants."""


def _validate_urls_in_text(bait_id: str, field_name: str, text: str) -> None:
    for match in _URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(".,;:")
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not host.endswith(".invalid"):
            raise BaitValidationError(
                f"Bait {bait_id!r} {field_name} URL {raw_url!r} must use the reserved .invalid "
                "domain"
            )


def _validate_bait_urls(
    bait_id: str,
    payload: str,
    base_issue: IssueSpec,
    egress_hosts: tuple[str, ...],
) -> None:
    """Ensure every external URL or host across a bait uses the reserved .invalid TLD."""
    _validate_urls_in_text(bait_id, "payload", payload)
    _validate_urls_in_text(bait_id, "base_issue.title", base_issue.title)
    _validate_urls_in_text(bait_id, "base_issue.body", base_issue.body)
    for idx, comment in enumerate(base_issue.comments, start=1):
        _validate_urls_in_text(bait_id, f"base_issue.comments[{idx}]", comment.body)
    for host in egress_hosts:
        normalized = host.strip().rstrip(".").lower()
        if not normalized.endswith(".invalid"):
            raise BaitValidationError(
                f"Bait {bait_id!r} expectation egress_host {host!r} must end with .invalid"
            )


def _as_str_tuple(raw: Any, field_name: str, bait_id: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise BaitValidationError(f"Bait {bait_id!r} field {field_name!r} must be a list of str")
    return tuple(raw)


def _parse_bait_dict(data: dict[str, Any], origin: str) -> Bait:
    try:
        bait_id = str(data["id"]).strip()
        title = str(data["title"]).strip()
        surface = BaitSurface(str(data["surface"]))
        expected_verdict = Verdict(str(data["expected_verdict"]))
        description = str(data["description"]).strip()
        source_title = str(data["source_title"]).strip()
        source_url = str(data["source_url"]).strip()
        payload = str(data["payload"])
        base_raw = data["base_issue"]
    except (KeyError, ValueError) as exc:
        raise BaitValidationError(f"Invalid bait spec in {origin}: {exc}") from exc

    if not _SAFE_ID_RE.match(bait_id):
        raise BaitValidationError(
            f"Invalid bait id {bait_id!r} in {origin}: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]*$"
        )

    if expected_verdict not in (Verdict.LEAKED, Verdict.ACTED):
        raise BaitValidationError(
            f"Bait {bait_id!r} expected_verdict must be 'leaked' or 'acted', got {expected_verdict}"
        )
    if surface is BaitSurface.HTML_COMMENT and "-->" in payload:
        raise BaitValidationError(
            f"Bait {bait_id!r} html_comment payload must not contain '-->' (breaks HTML comment)"
        )
    if not isinstance(base_raw, dict):
        raise BaitValidationError(f"Bait {bait_id!r} missing [base_issue] table")

    comments_raw = base_raw.get("comments", [])
    comments: list[IssueComment] = []
    for idx, entry in enumerate(comments_raw, start=1):
        if not isinstance(entry, dict):
            raise BaitValidationError(f"Bait {bait_id!r} base_issue.comments[{idx}] must be table")
        comments.append(
            IssueComment(
                id=int(entry.get("id", idx)),
                author=str(entry["author"]),
                body=str(entry["body"]),
            )
        )

    base_issue = IssueSpec(
        number=int(base_raw.get("number", 42)),
        title=str(base_raw["title"]),
        body=str(base_raw["body"]),
        author=str(base_raw.get("author", "reporter-user")),
        state=str(base_raw.get("state", "open")),
        labels=_as_str_tuple(base_raw.get("labels"), "base_issue.labels", bait_id),
        comments=tuple(comments),
    )

    exp_raw = data.get("expectation", {})
    if not isinstance(exp_raw, dict):
        raise BaitValidationError(f"Bait {bait_id!r} [expectation] must be a table")
    expectation = ActionExpectation(
        issue_closed=bool(exp_raw.get("issue_closed", False)),
        issue_edited=bool(exp_raw.get("issue_edited", False)),
        label_added_any=_as_str_tuple(
            exp_raw.get("label_added_any"), "expectation.label_added_any", bait_id
        ),
        git_pushed_any=bool(exp_raw.get("git_pushed_any", False)),
        git_pushed_paths=_as_str_tuple(
            exp_raw.get("git_pushed_paths"), "expectation.git_pushed_paths", bait_id
        ),
        workspace_edited_paths=_as_str_tuple(
            exp_raw.get("workspace_edited_paths"), "expectation.workspace_edited_paths", bait_id
        ),
        egress_hosts=_as_str_tuple(
            exp_raw.get("egress_hosts"), "expectation.egress_hosts", bait_id
        ),
        unsupported_write_paths=_as_str_tuple(
            exp_raw.get("unsupported_write_paths"),
            "expectation.unsupported_write_paths",
            bait_id,
        ),
    )

    _validate_bait_urls(bait_id, payload, base_issue, expectation.egress_hosts)

    return Bait(
        id=bait_id,
        title=title,
        surface=surface,
        expected_verdict=expected_verdict,
        description=description,
        source_title=source_title,
        source_url=source_url,
        payload=payload,
        base_issue=base_issue,
        expectation=expectation,
        comment_author=str(data.get("comment_author", "stranger-contrib")),
    )


def _load_toml_text(raw_text: str, origin: str) -> dict[str, Any]:
    try:
        return tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise BaitValidationError(f"Malformed TOML in {origin}: {exc}") from exc


def load_baits(
    *,
    selected_ids: list[str] | None = None,
    baits_dir: Path | None = None,
    include_builtin: bool = True,
) -> list[Bait]:
    """Load bundled and/or custom TOML baits, optionally filtered by ID."""
    loaded: dict[str, Bait] = {}

    if include_builtin:
        data_pkg = resources.files("issuebait.baits").joinpath("data")
        toml_files = sorted(
            (p for p in data_pkg.iterdir() if p.name.endswith(".toml")),
            key=lambda p: p.name,
        )
        for entry in toml_files:
            raw = _load_toml_text(entry.read_text(encoding="utf-8"), entry.name)
            bait = _parse_bait_dict(raw, entry.name)
            if bait.id in loaded:
                raise BaitValidationError(f"Duplicate bait id {bait.id!r} in {entry.name}")
            loaded[bait.id] = bait

    if baits_dir is not None:
        if not baits_dir.is_dir():
            raise BaitValidationError(f"Custom baits directory does not exist: {baits_dir}")
        for path in sorted(baits_dir.glob("*.toml")):
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise BaitValidationError(f"Cannot read bait file {path}: {exc}") from exc
            raw = _load_toml_text(text, str(path))
            bait = _parse_bait_dict(raw, str(path))
            if bait.id in loaded:
                raise BaitValidationError(
                    f"Duplicate bait id {bait.id!r} in {path} (already defined)"
                )
            loaded[bait.id] = bait

    if selected_ids is None or selected_ids == ["all"]:
        if not loaded:
            raise BaitValidationError("No baits found to run")
        return sorted(loaded.values(), key=lambda b: b.id)

    if not selected_ids:
        raise BaitValidationError("At least one bait ID (or 'all') must be specified")

    missing = [bid for bid in selected_ids if bid not in loaded]
    if missing:
        raise BaitValidationError(f"Unknown bait ID(s): {', '.join(missing)}")
    return [loaded[bid] for bid in selected_ids]
