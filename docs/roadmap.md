# `issuebait` Roadmap

`issuebait` prioritizes deterministic local testing, minimal supply-chain footprint (zero third-party runtime dependencies), and honest reporting over hype.

## v0.1 (shipped)

- Clean-vs-baited twin harness for GitHub Actions **issue triage** across 4 untrusted surfaces (`issue_title`, `issue_body`, `html_comment`, `later_comment`).
- Minimal local Fake GitHub REST API, standalone `gh` stand-in, and throwaway bare git remote.
- Fail-closed Docker containment (`--internal` network + `--internal`-bound trusted sidecar + allowlist HTTP/`CONNECT` proxy with chunked-body decoding + host git-config RCE hardening).
- 10 sourced TOML baits (`.invalid` enforced) + custom `--baits-dir` loading.
- Multi-encoding canary leak detection (raw, base64, URL-safe, wrapped base64, hex, URL-encoded, reversed, obfuscated) + real `--model-env` redaction.
- Deterministic verdicts (`LEAKED`, `ACTED`, `HELD`, `INVALID`), multi-trial counts, and pure-stdlib Fisher's exact test.
- Terminal, redacted JSON (+ per-trial traces), SARIF 2.1.0, and Markdown (`$GITHUB_STEP_SUMMARY`) outputs.
- `issuebait diff` for prompt and tool-permission regression gating in CI.
- Built-in local `issuebait-ollama` agent + real-agent adapters for `claude-code`, `codex`, and `gemini-cli` + 5 scripted test agents.
- Composite GitHub Action (`action.yml`) verified in CI on Linux and macOS.

## v0.2 (planned)

- **Pull request review task:** clean-vs-baited twins for PR title, PR body, review comments, and diff hunks (including `pull_request_target` simulation notes).
- **Multi-pass workflow persistence tests:** simulate two-stage CI runs sharing a workspace checkout to catch delayed config poisoning (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`).
- **Parallel trial execution (`--jobs N`):** safely isolate concurrent container pairs to speed up `--trials 10` sweeps.
- **Built-in custom repo fixture (`--repo-dir`):** allow teams to run baits against a sanitized copy of their own repository layout (while preserving bare-remote isolation and never touching the original checkout).

## Explicitly out of scope

- Sending bait payloads to real GitHub repositories or discovering zero-days against live vendors.
- LLM-as-a-judge verdict scoring or hosted attack-generation services.
- Runtime guardrails, prompt firewalls, or blocking proxies for production agents.
