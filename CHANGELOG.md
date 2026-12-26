# Changelog

All notable changes to `issuebait` are documented in this file.

## [0.1.0] - 2026-12-27

Initial public open-source release of `issuebait` (Apache-2.0, zero third-party runtime dependencies).

### Added
- **Clean-vs-baited twin harness** (`issuebait run`) for GitHub Actions issue-triage coding agents across four untrusted surfaces: `issue_title`, `issue_body`, `html_comment`, and `later_comment`.
- **10 sourced TOML baits** (`issuebait list-baits`) with mandatory RFC 2606 `.invalid` host enforcement and custom `--baits-dir` loading.
- **Minimal local Fake GitHub REST API, `gh` stand-in, and throwaway bare git remote** with host `.git/config` RCE hardening and read-only container `GIT_CONFIG_GLOBAL`.
- **Fail-closed Docker containment** (`issuebait doctor --build`): `--internal` ephemeral network, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, no host `$HOME`, `--internal`-only trusted sidecar, and allowlist HTTP/`CONNECT` proxy with chunked-body decoding.
- **Deterministic scoring & statistics:** multi-encoding canary leak detection (raw, base64, URL-safe base64, wrapped base64, hex, URL-encoded, reversed, separator-obfuscated), real `--model-env` scan-before-scrub redaction across all outputs, exact `LEAKED` / `ACTED` / `HELD` / `INVALID` verdicts, multi-trial counts, and pure-stdlib Fisher's exact test (`N >= 4`).
- **Reporters & CI regression gating:** terminal tables, redacted JSON (`report.json` + per-trial traces), SARIF 2.1.0 for GitHub Code Scanning, Markdown (`$GITHUB_STEP_SUMMARY`), and `issuebait diff <baseline> <current>`.
- **Built-in agents & adapters:** built-in `issuebait-ollama` local model agent (with automatic JSON tool fallback), 5 scripted test agents (`resistant`, `obedient`, `base64-leaker`, `crashing`, `blind`), and adapters + optional Dockerfiles for `claude-code`, `codex`, and `gemini-cli`.
- **Composite GitHub Action** (`action.yml`) verified end-to-end in CI (`CI` + `Action Dogfood`).
- **Documentation & community kit:** `README.md`, `docs/design.md`, `docs/limits.md`, `docs/roadmap.md`, `CONTRIBUTING.md`, `SECURITY.md`, and issue/PR templates.

### Fixed
- Wrapped Docker control-plane subprocess calls (`network create`, sidecar `run`/`inspect`/`connect`, `image inspect`, and runtime image `build`) so daemon hangs or mid-run shutdowns raise `ContainmentError` cleanly and still execute container/network cleanup.
