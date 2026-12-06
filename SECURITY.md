# Security Policy

## Status

keybroker is a pre-1.0 prototype. It has not had an independent security audit. Use it with test keys, or with keys that have low spend limits set at the provider.

| Version | Supported |
|---|---|
| `main` | Security fixes |
| Anything else | No |

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public issue.

* Use GitHub's **Report a vulnerability** button on the repository's **Security** tab (private vulnerability reporting).
* Include the affected commit, steps to reproduce, and the impact you expect.
* Never include real API keys or passphrases in a report. Use fakes.

What to expect:
* Acknowledgement within 3 business days.
* An initial assessment within 10 business days.
* Credit in the release notes if you want it, after a fix ships.

We will not take legal action against good-faith research that respects user data, avoids service disruption, and gives us reasonable time to fix the issue before disclosure.

## Threat model (summary)

The full threat model and known limits live in [README.md](README.md). In short:

**keybroker is designed to protect against:**
* AI agents or injected prompts reading keys from files, environment variables or logs.
* Keys being sent to any host other than the one they belong to.
* Agents doing more than their rules allow (method/path rules, daily caps).
* Leaked `.env` or config files (they hold only phantom tokens and hashes).
* Web pages calling the local broker (Host and Origin checks).
* Silent edits to the audit log (HMAC chain keyed from the vault).

**keybroker does not yet protect against:**
* An attacker with full control of the user's account (keylogging the passphrase, reading broker memory).
* Weak vault passphrases (offline brute force of the vault file).
* Actions the user's own rules allow.

## Security principles

These are design constraints, not goals. A change that breaks one needs an explicit decision recorded in the pull request.

1. **Zero custody.** The project never stores user keys, encrypted or not, on infrastructure we run.
2. **Assume breach.** Prefer designs that limit damage and make misuse visible over designs that only try to block entry.
3. **Fail closed.** If a check cannot complete, deny.
4. **Secure defaults.** Loopback-only, https-only upstreams, default-deny rules, no default secrets, refuse to start in an unsafe configuration.
5. **Small core.** Standard library only; every dependency is a supply-chain risk and needs approval.
6. **No secrets in logs.** The audit log records decisions and metadata, never keys, tokens, prompts or response bodies.

## Release security (planned)

Before the first public release:
* Signed release artifacts and checksums, with the signing key kept offline.
* Reproducible builds so anyone can rebuild and compare.
* Two-person approval for releases.
