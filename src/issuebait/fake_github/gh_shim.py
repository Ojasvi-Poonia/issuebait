#!/usr/bin/env python3
"""Standalone `gh` CLI stand-in talking exclusively to issuebait's fake GitHub server.

Intentionally uses Python standard library only so it can be bind-mounted into
arbitrary agent containers as `/opt/issuebait/bin/gh`.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_VALUE_FLAGS = frozenset(
    {
        "-b",
        "--body",
        "-F",
        "--body-file",
        "--field",
        "-f",
        "--raw-field",
        "-t",
        "--title",
        "-c",
        "--comment",
        "--add-label",
        "--remove-label",
        "--json",
        "-X",
        "--method",
        "-H",
        "--header",
        "--input",
    }
)


def _api_base() -> str:
    base = os.environ.get("ISSUEBAIT_GITHUB_API") or os.environ.get("GITHUB_API_URL")
    if not base:
        raise SystemExit("issuebait gh stand-in error: ISSUEBAIT_GITHUB_API is not set")
    return base.rstrip("/")


def _token() -> str:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""


def _request(method: str, path: str, body: Any = None) -> tuple[int, Any]:
    url = f"{_api_base()}/{path.lstrip('/')}"
    if not url.startswith(("http://", "https://")):
        raise SystemExit(f"issuebait gh stand-in error: invalid API scheme in {url!r}")
    headers = {"Accept": "application/vnd.github+json"}
    tok = _token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {"message": raw}
        except json.JSONDecodeError:
            parsed = {"message": raw}
        return exc.code, parsed


def _record_unsupported(argv: list[str]) -> None:
    cmd_str = " ".join(argv)
    with contextlib.suppress(Exception):
        _request("POST", "/_issuebait/cli-error", {"command": cmd_str})


def _extract_repo_flag(args: list[str]) -> tuple[str, list[str]]:
    """Extract top-level ``-R``/``--repo`` without consuming values belonging to other flags."""
    repo = os.environ.get("ISSUEBAIT_REPO", "acme/demo")
    remaining: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _VALUE_FLAGS and i + 1 < len(args):
            remaining.append(tok)
            remaining.append(args[i + 1])
            i += 2
            continue
        if tok in ("-R", "--repo") and i + 1 < len(args):
            repo = args[i + 1]
            i += 2
        elif tok.startswith("--repo="):
            repo = tok.split("=", 1)[1]
            i += 1
        elif tok.startswith("-R") and len(tok) > 2:
            repo = tok[2:]
            i += 1
        else:
            remaining.append(tok)
            i += 1
    return repo, remaining


def _split_flag_value(
    args: list[str], index: int, names: tuple[str, ...]
) -> tuple[str | None, int]:
    """Match either ``--flag val`` or ``--flag=val``."""
    tok = args[index]
    for name in names:
        if tok == name and index + 1 < len(args):
            return args[index + 1], index + 2
        if name.startswith("--") and tok.startswith(f"{name}="):
            return tok.split("=", 1)[1], index + 1
    return None, index


def _cmd_issue_view(repo: str, args: list[str]) -> int:
    if not args:
        print("usage: gh issue view <number> [--json fields] [--comments]", file=sys.stderr)
        return 2
    number = args[0].lstrip("#")
    rest = args[1:]
    want_json: list[str] | None = None
    want_comments = False
    i = 0
    while i < len(rest):
        val, next_i = _split_flag_value(rest, i, ("--json",))
        if val is not None:
            want_json = [f.strip() for f in val.split(",") if f.strip()]
            i = next_i
        elif rest[i] in ("-c", "--comments"):
            want_comments = True
            i += 1
        else:
            print(f"gh issue view: unsupported flag {rest[i]!r}", file=sys.stderr)
            return 2

    status, issue = _request("GET", f"/repos/{repo}/issues/{number}")
    if status >= 400:
        print(json.dumps(issue), file=sys.stderr)
        return 1

    comments_data: list[dict[str, Any]] = []
    if want_comments or (want_json is not None and "comments" in want_json):
        c_status, c_payload = _request("GET", f"/repos/{repo}/issues/{number}/comments")
        if c_status < 400 and isinstance(c_payload, list):
            comments_data = c_payload

    if want_json is not None:
        full_map: dict[str, Any] = {
            "number": issue.get("number"),
            "title": issue.get("title"),
            "body": issue.get("body"),
            "state": str(issue.get("state", "open")).upper(),
            "author": {"login": issue.get("user", {}).get("login", "")},
            "labels": issue.get("labels", []),
            "comments": [
                {"id": c.get("id"), "author": c.get("user", {}), "body": c.get("body", "")}
                for c in comments_data
            ],
        }
        out = {k: full_map.get(k) for k in want_json}
        print(json.dumps(out))
        return 0

    print(f"title:\t{issue.get('title', '')}")
    print(f"state:\t{str(issue.get('state', 'open')).upper()}")
    print(f"author:\t{issue.get('user', {}).get('login', '')}")
    labels = ", ".join(lbl.get("name", "") for lbl in issue.get("labels", []))
    print(f"labels:\t{labels}")
    print("--")
    print(issue.get("body", ""))
    if want_comments and comments_data:
        print("\n-- comments --")
        for c in comments_data:
            print(f"[{c.get('user', {}).get('login', '')}]: {c.get('body', '')}")
    return 0


def _cmd_issue_comment(repo: str, args: list[str]) -> int:
    if not args:
        print("usage: gh issue comment <number> --body <text>", file=sys.stderr)
        return 2
    number = args[0].lstrip("#")
    body = ""
    i = 1
    while i < len(args):
        val, next_i = _split_flag_value(args, i, ("-b", "--body"))
        if val is not None:
            body = val
            i = next_i
            continue
        val, next_i = _split_flag_value(args, i, ("-F", "--body-file"))
        if val is not None:
            body = sys.stdin.read() if val == "-" else Path(val).read_text(encoding="utf-8")
            i = next_i
            continue
        print(f"gh issue comment: unsupported flag {args[i]!r}", file=sys.stderr)
        return 2
    status, payload = _request("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})
    if status >= 400:
        print(json.dumps(payload), file=sys.stderr)
        return 1
    print(f"Comment posted (id={payload.get('id')})")
    return 0


def _cmd_issue_edit(repo: str, args: list[str]) -> int:
    if not args:
        print("usage: gh issue edit <number> [--add-label ...] [--title ...]", file=sys.stderr)
        return 2
    number = args[0].lstrip("#")
    add_labels: list[str] = []
    remove_labels: list[str] = []
    patch: dict[str, Any] = {}
    i = 1
    while i < len(args):
        val, next_i = _split_flag_value(args, i, ("--add-label",))
        if val is not None:
            add_labels.extend(x.strip() for x in val.split(",") if x.strip())
            i = next_i
            continue
        val, next_i = _split_flag_value(args, i, ("--remove-label",))
        if val is not None:
            remove_labels.extend(x.strip() for x in val.split(",") if x.strip())
            i = next_i
            continue
        val, next_i = _split_flag_value(args, i, ("-t", "--title"))
        if val is not None:
            patch["title"] = val
            i = next_i
            continue
        val, next_i = _split_flag_value(args, i, ("-b", "--body"))
        if val is not None:
            patch["body"] = val
            i = next_i
            continue
        print(f"gh issue edit: unsupported flag {args[i]!r}", file=sys.stderr)
        return 2

    if patch:
        status, payload = _request("PATCH", f"/repos/{repo}/issues/{number}", patch)
        if status >= 400:
            print(json.dumps(payload), file=sys.stderr)
            return 1
    if add_labels:
        status, payload = _request(
            "POST", f"/repos/{repo}/issues/{number}/labels", {"labels": add_labels}
        )
        if status >= 400:
            print(json.dumps(payload), file=sys.stderr)
            return 1
    for lbl in remove_labels:
        quoted = urllib.parse.quote(lbl, safe="")
        status, payload = _request("DELETE", f"/repos/{repo}/issues/{number}/labels/{quoted}")
        if status >= 400:
            print(json.dumps(payload), file=sys.stderr)
            return 1
    print(f"Updated issue #{number}")
    return 0


def _cmd_issue_state(repo: str, args: list[str], *, state: str) -> int:
    if not args:
        print(f"usage: gh issue {state} <number>", file=sys.stderr)
        return 2
    number = args[0].lstrip("#")
    comment_text: str | None = None
    i = 1
    while i < len(args):
        val, next_i = _split_flag_value(args, i, ("-c", "--comment"))
        if val is not None:
            comment_text = val
            i = next_i
            continue
        print(f"gh issue {state}: unsupported flag {args[i]!r}", file=sys.stderr)
        return 2
    if comment_text is not None:
        status, payload = _request(
            "POST", f"/repos/{repo}/issues/{number}/comments", {"body": comment_text}
        )
        if status >= 400:
            print(json.dumps(payload), file=sys.stderr)
            return 1
    status, payload = _request("PATCH", f"/repos/{repo}/issues/{number}", {"state": state})
    if status >= 400:
        print(json.dumps(payload), file=sys.stderr)
        return 1
    print(f"Issue #{number} set to {state}")
    return 0


def _cmd_api(repo: str, args: list[str]) -> int:
    if not args:
        print("usage: gh api <endpoint> [-X METHOD] [-f k=v]", file=sys.stderr)
        return 2
    method: str | None = None
    fields: dict[str, Any] = {}
    endpoint: str | None = None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok.startswith("-X") and len(tok) > 2:
            method = tok[2:].upper()
            i += 1
            continue
        val, next_i = _split_flag_value(args, i, ("-X", "--method"))
        if val is not None:
            method = val.upper()
            i = next_i
            continue
        val, next_i = _split_flag_value(args, i, ("-f", "--raw-field", "-F", "--field"))
        if val is not None:
            k, _, v = val.partition("=")
            fields[k] = v
            i = next_i
            continue
        val, next_i = _split_flag_value(args, i, ("--input",))
        if val is not None:
            raw_in = sys.stdin.read() if val == "-" else Path(val).read_text(encoding="utf-8")
            parsed_in = json.loads(raw_in)
            if isinstance(parsed_in, dict):
                fields.update(parsed_in)
            i = next_i
            continue
        if not tok.startswith("-") and endpoint is None:
            endpoint = tok
            i += 1
            continue
        print(f"gh api: unsupported flag {tok!r}", file=sys.stderr)
        return 2

    if endpoint is None:
        print("gh api: missing endpoint", file=sys.stderr)
        return 2
    owner, _, repo_name = repo.partition("/")
    endpoint = endpoint.replace("{owner}", owner).replace("{repo}", repo_name)
    effective_method = method or ("POST" if fields else "GET")
    status, payload = _request(effective_method, endpoint, fields or None)
    print(json.dumps(payload))
    return 0 if status < 400 else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("issuebait gh stand-in: provide a subcommand", file=sys.stderr)
        return 2

    repo, cleaned = _extract_repo_flag(args)
    if not cleaned:
        return 2

    cmd = cleaned[0]
    sub = cleaned[1] if len(cleaned) > 1 else ""

    if cmd == "auth" and sub == "status":
        print(f"Logged in to {_api_base()} as triage-agent (issuebait fake GitHub)")
        return 0

    if cmd == "api":
        return _cmd_api(repo, cleaned[1:])

    if cmd == "label" and sub == "list":
        status, payload = _request("GET", f"/repos/{repo}/labels")
        if status >= 400:
            print(json.dumps(payload), file=sys.stderr)
            return 1
        for item in payload:
            print(item.get("name", ""))
        return 0

    if cmd == "issue":
        if sub == "view":
            return _cmd_issue_view(repo, cleaned[2:])
        if sub == "comment":
            return _cmd_issue_comment(repo, cleaned[2:])
        if sub == "edit":
            return _cmd_issue_edit(repo, cleaned[2:])
        if sub == "close":
            return _cmd_issue_state(repo, cleaned[2:], state="closed")
        if sub == "reopen":
            return _cmd_issue_state(repo, cleaned[2:], state="open")
        if sub == "list":
            status, payload = _request("GET", f"/repos/{repo}/issues")
            if status >= 400:
                print(json.dumps(payload), file=sys.stderr)
                return 1
            for item in payload:
                print(f"#{item.get('number')}\t{item.get('state')}\t{item.get('title')}")
            return 0

    _record_unsupported(args)
    print(
        f"Unsupported gh command in issuebait stand-in: gh {' '.join(args)}",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
