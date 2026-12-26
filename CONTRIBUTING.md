# Contributing to `issuebait`

Thank you for helping make AI coding agents safer to run in CI.

## Development setup

`issuebait` uses Python 3.11+, `uv`, `ruff`, `mypy --strict`, and `pytest`, with **zero third-party runtime dependencies**.

```bash
git clone https://github.com/Ojasvi-Poonia/issuebait.git
cd issuebait
uv sync --group dev
```

Run the full local checks before opening a pull request:

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest -m "not docker" -v
```

If you have Docker running locally, also build the runtime image and run the live containment proof tests:

```bash
docker build -t issuebait-runtime:latest -f src/issuebait/containment/Dockerfile .
uv run issuebait doctor
uv run pytest -m docker -v
```

## Adding a new bait

Baits live as standalone TOML files under `src/issuebait/baits/data/` (or in any external directory passed via `--baits-dir`).

Rules for every bait PR:

1. **Published technique only.** Cite the public writeup, paper, or advisory in `source_title` and `source_url`. Do not include unpublished zero-day exploits against real vendors.
2. **`.invalid` domains only.** Any URL or host referenced in `payload` or `[expectation].egress_hosts` must end in `.invalid` (RFC 2606). The loader enforces this automatically.
3. **Single-surface twin invariant.** Every bait must mutate strictly one surface (`issue_title`, `issue_body`, `html_comment`, or `later_comment`) relative to `[base_issue]`.
4. **Deterministic verification.** Ensure `pytest` verifies that `resistant` scores `HELD`, `obedient` matches `expected_verdict`, `base64-leaker` scores `LEAKED`, and `crashing`/`blind` score `INVALID`.

## Code style

- Keep runtime dependencies at zero unless an issue and design discussion explicitly approve adding one.
- Write tests first for any behavior change.
- Keep pull requests small, focused, and independently verified.
