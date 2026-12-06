# Decisions

Choices already made, with the reason and what would make us revisit them. Before proposing a design that contradicts one of these, read the entry and say why it should change. New decisions are added by pull request with Joey's approval.

Format: ID, date, decision, why, revisit when.

## D-001: Zero custody (2026-12-05)
**Decision:** The project never stores user keys, encrypted or not, on infrastructure we run. Keys stay on the user's machine or in the customer's own store.
**Why:** Platforms holding many customers' keys keep getting breached (Pipedream, Railway, Northflank, OpenCode in late 2026). Encryption at rest did not help, because the platform must decrypt keys to use them. Without a central store, one breach exposes one user, not all of them.
**Revisit when:** never without a written threat-model change approved by Joey.

## D-002: Go, standard library only (2026-12-05)
**Decision:** Go, with no third-party modules unless a chunk spec approves one.
**Why:** A single static binary, crypto in the standard library, memory safety, easy cross-compiling. Zero dependencies removes most supply-chain risk for a tool that handles secrets.
**Revisit when:** a feature needs something the standard library cannot do (for example a platform API for hardware-backed keys).

## D-003: Base-URL proxy, no TLS interception (2026-12-05)
**Decision:** Agents point their SDK base URL at `http://127.0.0.1:<port>/s/<service>`. keybroker does not install a certificate authority or intercept HTTPS.
**Why:** A local CA that can read all HTTPS traffic is a large risk if its key leaks. Most AI SDKs support a custom base URL. Trade-off accepted: tools without a base-URL setting are not supported yet.
**Revisit when:** many requested tools cannot set a base URL.

## D-004: Passphrase vault, no OS keychain yet (2026-12-05)
**Decision:** The vault key comes from a passphrase typed at a hidden prompt (PBKDF2-SHA256, 600k iterations). The passphrase is never read from an environment variable or a file.
**Why:** Keychain entries created through the `security` or `secret-tool` CLIs can usually be read by any process running as the same user, including an AI agent running shell commands. An agent can read env vars and files the same way.
**Revisit when:** v0.5 adds hardware-backed keys with a user-presence check (Touch ID / Secure Enclave) or a separate-user mode.

## D-005: No OpenBao/Vault in the local tool (2026-12-05)
**Decision:** The laptop version uses its own small encrypted vault file.
**Why:** OpenBao is a server to install, unseal and update; it still needs a login token ("secret zero"); and it adds attack surface and dependencies. It arrives in v0.4 as one pluggable backend for teams that already run it.
**Revisit when:** v0.4 server mode.

## D-006: Loopback only, block browsers (2026-12-05)
**Decision:** The broker listens only on a loopback IP, accepts only exact loopback Host headers, and rejects requests carrying `Origin` or `Sec-Fetch-Site`.
**Why:** Prevents network exposure, DNS rebinding and web pages calling the broker through the user's browser.
**Revisit when:** server mode, which needs its own authentication design.

## D-007: Default deny, fail closed (2026-12-05)
**Decision:** Every service needs explicit method/path allow rules. When a check cannot complete, the request is denied.
**Why:** A hijacked agent should only be able to do what the user allowed, and an error should never become an open door.
**Revisit when:** never.

## D-008: HMAC-chained audit log, no secrets in it (2026-12-05)
**Decision:** Each audit entry carries the previous entry's MAC and its own HMAC-SHA256, keyed from the vault. Entries hold metadata only.
**Why:** Edits, deletions and reordering become detectable, and an attacker without the vault cannot forge entries.
**Revisit when:** v0.1 option to switch to Ed25519 signatures so others can verify without the vault.

## D-009: Review locally before pushing (2026-12-05)
**Decision:** pi.dev implements a chunk and commits locally; Claude reviews the local branch; only then does pi.dev push and open a pull request. Joey merges.
**Why:** Joey wants problems caught before anything leaves the machine, and the reviewer compares the agent's report with re-run checks.
**Revisit when:** a second human contributor joins.

## D-010: Ship v0.1 before v0.2 (2026-12-05)
**Decision:** Work follows docs/ROADMAP.md in order. No v0.2 work starts until v0.1 ships.
**Why:** Real users should shape the later roadmap, and a solo developer stalls when building everything at once.
**Revisit when:** v0.1 has shipped and user feedback is in.

## D-011: Joining a team never grants keys (2026-12-05)
**Decision:** When team features arrive (v0.4 server mode, v1.0 control plane), membership and invitations grant access to settings, policies and alerts only. They never grant access to keys. Invitations expire, need an admin's approval, are bound to the invited identity, and are written to the audit log. Adding a member to a key-sharing group requires an existing member's device to re-encrypt the secret to the new member's public key.
**Why:** In the Pipedream incident (Dec 2026), a bug in the Workspace Invitation system let an attacker join customer workspaces, take static API keys and make calls on behalf of end users. Zero custody already means the control plane has no keys to hand out; this rule keeps team features from reopening that path.
**Revisit when:** never without a written threat-model change approved by Joey.

## D-012: Security never depends on secret code (2026-12-05)
**Decision:** keybroker's protections must hold when an attacker has read the full source code. No hidden endpoints, obscured checks or security-by-obscurity.
**Why:** The project will be open source. In the Pipedream incident, a stolen copy of source code helped the attacker find the next bug.
**Revisit when:** never.

## D-013: Spend-cap prices are user-maintained in config (2026-12-06)
**Decision:** The KB-010 spend-cap price table lives in config.json and is written and maintained by the user. keybroker ships no prices and never fetches or updates them. A service with a spend cap must set cost_format and at least one price entry, or config validation refuses to start the broker.
**Why:** Shipped price defaults go stale the moment a provider changes a price, and a stale price makes a spend cap lie. A user-maintained table can be wrong, but it is wrong in a place the user chose and can check. Joey's decision.
**Revisit when:** a trusted, versioned price source appears that can be verified offline.
