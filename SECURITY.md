# Security Policy

## Scope and intended use

`issuebait` is a defensive testing harness for evaluating **your own** prompts, tool policies, and CI coding agent configurations locally against synthetic canary secrets and a local fake GitHub server.

- Never point `issuebait` or its bait payloads at real third-party repositories.
- Every network address in bundled baits uses the reserved `.invalid` TLD (RFC 2606).
- `issuebait run` fails closed if Docker container containment cannot be established.

## Reporting a vulnerability in `issuebait`

If you discover a containment escape, credential redaction flaw, or other security bug in `issuebait` itself:

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately using GitHub Security Advisories on `Ojasvi-Poonia/issuebait` (or email `i.ojasvipoonia@gmail.com`).
3. Include reproduction steps, your OS/Docker version, and any affected versions.

We will acknowledge reports within 72 hours and coordinate a fix before public disclosure.
