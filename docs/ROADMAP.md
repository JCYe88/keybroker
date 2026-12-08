# Roadmap

Work ships in releases. Each release is split into chunks (`KB-<id>`). One chunk is one branch and one pull request. Rule: ship v0.1 before starting v0.2.

Status values: `todo`, `spec` (spec written, waiting for approval), `in progress`, `review`, `done`, `needs decision`.

## v0.1: Launchable local tool

Goal: a local tool that a developer can install in one command, that fixes the problems found in real use, and that has the features no competitor offers free to developers (decoy tokens, per-agent tokens, spend caps).

### KB-001: migrate-env detects custom base URLs (status: done)
`migrate-env` maps `OPENAI_API_KEY` to api.openai.com even when the file sets `OPENAI_BASE_URL` to another host (for example a LiteLLM server). That sends the key to the wrong upstream.
- [x] If the file sets a preset's base-URL variable to a non-default host, `migrate-env` does not apply the preset silently. It prints the detected host and skips that key with a message telling the user to run `add` with `--upstream`.
- [x] The dry run shows the skip.
- [x] Tests cover default host, custom host and missing base URL.

### KB-002: Refuse secrets in `--format` (status: done)
A user typed their real key into `--format`, which put it in shell history.
- [x] `add` rejects a `--format` value that does not contain `{secret}` exactly once, or that contains a long token-like string, before any prompt appears.
- [x] The error tells the user the key may now be in shell history and suggests rotating it.
- [x] Tests cover a valid format, a missing placeholder and an embedded key.

### KB-003: Verify the key before saving it (status: done)
Bad keys slipped into the vault silently twice during testing.
- [x] After the user pastes a key, `add` makes one request to the service's verify endpoint on the pinned upstream (presets define it, for example `GET /v1/models`; custom services use `--verify-path`).
- [x] 2xx saves the key. 401/403 refuses to save and says the provider rejected the key. Network errors refuse to save unless `--no-verify` is passed.
- [x] The verify request only goes to the pinned upstream host and never logs the key.
- [x] Tests use `httptest.NewTLSServer` for success, rejection and network failure.

### KB-004: Daily caps reset at local midnight (status: done)
Caps currently reset at 00:00 UTC, which is 4pm in California.
- [x] Caps reset at local midnight by default. Config gains an optional `timezone` (IANA name); invalid values fail validation.
- [x] `list` shows when the cap resets.
- [x] Existing `usage.json` files keep working.

### KB-005: Clarify decision vs upstream status (status: done)
Audit entries show `"decision":"allow","status":401`, which reads as a contradiction.
- [x] README explains that `status` is the upstream's answer.
- [x] `verify-audit` gains `--show` to print entries in a readable table with an "upstream" column.
- [x] The audit JSON format does not change (old logs still verify).

### KB-006: Audit write failures fail closed (status: done)
`broker.log` ignores audit write errors (`_ = b.audit.Append(e)`). A full disk would let requests through unlogged.
- [x] If the audit entry for a request cannot be written, the broker denies that request with 503 and prints an error to stderr.
- [x] Remaining ignored errors in the code either get handled or get a same-line reason (ANTI-SLOP.md section 8).
- [x] Tests simulate a failing audit writer.

### KB-007: Decoy tokens (status: done)
- [x] `keybroker decoy create --label <where-planted>` prints a decoy `kb_` token once and stores its hash and label.
- [x] Any request with a decoy token is denied (401, same message as a bad token), audited as `decoy`, and prints a prominent alert to stderr with the label.
- [x] `keybroker decoy list` and `keybroker decoy remove <label>`.
- [x] Tests prove a decoy never reaches an upstream and always alerts.

### KB-008: Per-agent tokens (status: done)
- [x] A service can have several named tokens (`keybroker token add <service> --agent pi --cap 2000`), each with its own optional daily cap.
- [x] The audit log records the agent name. `list` shows usage per agent.
- [x] `keybroker token revoke <service> --agent <name>` disables one token without affecting others.
- [x] Config migration keeps existing single-token services working.

### KB-009: Panic button (status: done)
- [x] `keybroker lock` makes a running broker deny every request (423) until `keybroker unlock`, which asks for the passphrase.
- [x] The lock survives a broker restart.
- [x] `lock` prints a "report and revoke" checklist: each service, its provider's key-revocation page, and the commands to rotate the key. Where a provider supports leaked-key reporting, the checklist says how; nothing is sent automatically.
- [x] Decision made (D1): `lock` reaches the running broker through a lock file the broker checks per request, latched in memory once seen; only a valid unlock proof clears the latch.

### KB-010: Spend caps for AI APIs (status: done)
- [x] For OpenAI-compatible and Anthropic responses, the broker reads token usage (non-streaming JSON and the final usage event in streams) and adds cost from a per-model price table in config. Local models are priced by the user (for example a `"*"` entry at 0).
- [x] Each service and each agent can have a daily dollar cap. A request is refused (429) once the cap is reached.
- [x] README states the overshoot limit: every request already in flight when the cap is reached can exceed it, because cost is known only after the response.
- [x] Decision made: user-maintained price table in config; no shipped prices.

### KB-011: OpenAI-compatible presets (status: done)
- [x] `openai-compatible` preset for LiteLLM, vLLM and similar servers: requires `--upstream`; allows `GET /v1/models`, `POST /v1/chat/completions`, `POST /v1/completions`, `POST /v1/embeddings`; verify path `GET /v1/models`.
- [x] README section for using keybroker with a coding agent's model config (base URL plus `kb_` token).

### KB-012: Start at login and reload (status: done)
- [x] `keybroker reload` applies added or removed services without restarting.
- [x] Optional start at login on macOS (launchd).
- [x] Decision made: starts sealed; `keybroker unlock` sends the passphrase over a 0600 Unix socket; nothing stores it.

### KB-013: Release and launch (status: in progress)
- [x] License chosen (Joey's decision). Apache-2.0.
- [x] Release builds for macOS and Linux with checksums and GitHub attestations; Homebrew formula template (tap updated by hand).
- [ ] README quick start that works in two minutes; demo recording of a blocked prompt-injection attempt.
- [x] Repo made public only after KB-001 to KB-006 are done.

### KB-014: migrate-env skips keys defined more than once (status: done)
A key variable defined more than once in the .env file is skipped instead of migrating one value and leaving the other.

### KB-016: Scan for known Go vulnerabilities in CI (status: done)
The CI workflow and the release workflow's `test` job run govulncheck against `./...`; it fails the job on any reachable known vulnerability.

## v0.2: Agent safety

### KB-017: Run keybroker safely on Windows (status: done)
- [x] Real Windows `CheckPrivate` and `CheckOwnedByUser`: a path is private only when its owner is the current user, its DACL is protected, and every allow ACE belongs to the current user, SYSTEM or Administrators; anything else, and any ACL that cannot be read, fails closed.
- [x] Paths keybroker creates (home folder, secret files, audit log) get the private DACL; an existing path is never re-permissioned.
- [x] Hidden passphrase input on the Windows console (clear `ENABLE_ECHO_INPUT`, restore on every exit path).
- [x] The control socket stays an AF_UNIX socket protected by the home folder ACL; `service install|uninstall` refuses on Windows.
- [x] CI runs the test job on Linux, macOS and Windows.

### KB-018: Windows release builds (status: in progress)
Release builds for Windows (amd64, arm64) with checksums and attestations, after KB-017 lands and the Windows test job is green. The `windows/arm64` archive is built but not tested (no test runs on Windows ARM); the README says so.

- Phone approval for risky actions (for example through ntfy or Telegram).
- Private prompt-injection check on tool results, running on a local model.
- `keybroker exec -- <cmd>` wrapper that sets base URLs and tokens for one command.

## v0.3: MCP gateway
- MCP server with per-session short-lived tokens.
- Agents sign requests (proof of possession) instead of plain bearer `kb_` tokens.

## v0.4: Server and teams
- Docker and Kubernetes mode, workload identity for agents.
- Multi-user OAuth for about 10 apps.
- Pluggable storage: built-in encrypted file, OpenBao/Vault, cloud KMS, TPM.
- Team sharing with secrets encrypted to each member's public key.

## v0.5: Hardware-backed keys
- Touch ID / Secure Enclave on macOS; separate-user mode.

## v1.0: Control plane
- Hosted control plane that holds no keys: signed policies, fleet view, alerts, approvals routing, offboarding, rotation.
- Self-hosted control-plane license for strict enterprises.

## Ongoing
- Fuzz tests for path parsing, config validation and redaction.
- Signed reproducible releases, two-person release approval.
- Third-party audit and bug bounty before v1.0.
