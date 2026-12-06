# AGENTS.md

Instructions for any AI coding agent working in this repository (pi.dev, Claude Code, Codex, others). Read this file, [ANTI-SLOP.md](ANTI-SLOP.md) and [SECURITY.md](SECURITY.md) before changing code.

## What this project is

keybroker lets AI agents use API keys without seeing them. Real keys live in an encrypted vault on the user's machine. Agents get phantom tokens (`kb_...`). A localhost proxy checks each request against per-service rules and injects the real key only for the one upstream host that key belongs to. We never hold user keys, and that design constraint overrides convenience.

Roadmap and acceptance criteria: [docs/ROADMAP.md](docs/ROADMAP.md). Design decisions already made, and why: [docs/DECISIONS.md](docs/DECISIONS.md). Read it before proposing a design that contradicts one of them.

## Roles

* **Joey** owns the project, approves plans and merges pull requests.
* **The coding agent** (usually pi.dev) implements one roadmap item ("chunk") per branch, commits locally, writes the chunk report to `.chunk-report.md` and stops. It does not push or open a pull request until Joey says the review passed.
* **Claude** acts as product manager and reviewer: writes chunk specs and prompts, reviews pull requests, keeps the roadmap current. Claude does not merge.

## Commands

```bash
gofmt -l .                 # must print nothing
go vet ./...
go test -race ./...
go build -trimpath -o keybroker ./cmd/keybroker
```

Run all four before asking for review. Paste their real output in the chunk report.

## Layout

```
cmd/keybroker/        CLI entry point and commands
internal/broker/      proxy handler, phantom tokens, caps, response redaction
internal/vault/       encrypted vault (AES-256-GCM, PBKDF2-SHA256)
internal/audit/       HMAC-chained audit log
internal/config/      services, presets, validation
internal/envfile/     .env parsing and rewriting
internal/prompt/      hidden terminal input
internal/fsutil/      atomic 0600 writes, permission checks
```

## Security-sensitive code

Changes to these need a "Security impact" section in the pull request that names the threat each touched check defends against:

* `internal/vault/` (all files)
* `internal/audit/` (all files)
* `internal/broker/broker.go`, `phantom.go`, `redact.go`, `usage.go`
* `internal/config/config.go` (`Validate` functions and presets)
* `internal/fsutil/`, `internal/prompt/`

## Hard rules

1. **Go standard library only.** No third-party modules without Joey's written approval in the chunk spec.
2. **No real secrets anywhere:** not in code, tests, fixtures, commits, pull request text or logs. Use `sk-EXAMPLE-0000` and `kb_EXAMPLE` style fakes.
3. **Fail closed.** If a check cannot complete, deny the request.
4. **Never weaken a security default** (loopback-only listen, https-only upstreams, default-deny rules, permission checks, no passphrase from env or files, TLS verification on) without sign-off.
5. **Every behavior change ships with tests.** Every new security check ships with a test that proves it blocks its attack.
6. **No network in tests.** Use `httptest`.
7. **One chunk per branch.** Branch name: `<type>/kb-<nnn>-<short-name>`, for example `fix/kb-014-migrate-env-duplicate-keys` (see the branch and PR naming rules in [CONTRIBUTING.md](CONTRIBUTING.md)). Commit locally; do not push or open a pull request until Joey confirms the review passed.
8. **No drive-by changes.** List problems you notice outside the task in the report.
9. **Keep docs true.** If behavior changes, update README.md (usage, threat model, known limits) in the same pull request.
10. **Audit log and config formats are contracts.** Do not rename or remove JSON fields without a migration plan in the spec; old audit logs must still verify.
11. **This file wins over skills.** If an installed skill (for example a Go best-practices skill) conflicts with AGENTS.md, ANTI-SLOP.md or SECURITY.md, follow these files and mention the conflict in the chunk report.
12. **No tool installs without approval.** Do not run `go install`, `brew`, `npx`, `pip` or any other installer, even when a skill suggests it. Ask Joey in the chunk report instead.

## Go conventions

* Return errors; wrap with context (`fmt.Errorf("load config: %w", err)`). No `panic` for expected conditions.
* Doc comments on every exported identifier and every security check. Say what the check defends against.
* Keep functions short. Prefer the direct version over an abstraction with one implementation.
* Errors shown to users say what happened and what to do next (see ANTI-SLOP.md section 5).
* Constant-time comparison (`crypto/subtle`, `hmac.Equal`) for anything secret-derived.
* Use `crypto/rand` for anything random.

## Definition of done

* The chunk spec's acceptance criteria are met, each one checked off in the report.
* `gofmt`, `go vet` and `go test -race` pass, with output pasted.
* New behavior has tests; security checks have attack tests.
* README and docs updated where behavior changed.
* The report follows ANTI-SLOP.md.

## Workflow for each chunk

1. Create branch `<type>/kb-<nnn>-<short-name>` from an up-to-date `main` (naming rules in [CONTRIBUTING.md](CONTRIBUTING.md)).
2. Implement the chunk, run the four commands, commit locally.
3. Write the chunk report to `.chunk-report.md` in the repo root (it is gitignored) and stop.
4. Claude reviews the local branch. If it requests changes, Joey passes you a fix prompt; fix, commit, update `.chunk-report.md`, stop again.
5. When Joey says the review passed, push the branch and open a pull request with `.chunk-report.md` as the description and a Conventional Commits title (`gh pr create --title "fix(migrate-env): KB-014 skip keys defined twice" --body-file .chunk-report.md`).

## Chunk report (`.chunk-report.md`, later the pull request description)

Use this structure exactly. It is required structure, not a wrap-up.

```markdown
## Chunk
KB-<id>: <title>

## Deviations from the spec
None. / <what differs and why>

## What changed
<counts and facts: files changed, tests added, commands added>

## Acceptance criteria
- [x] <criterion 1>
- [ ] <criterion 2> (not done: <reason>)

## Security impact
<which checks changed and the threat each defends against, or "None: does not touch secret handling.">

## Verification
<exact commands and trimmed real output for gofmt, go vet, go test -race>

## Not verified
<anything you could not test, or "Nothing.">

## Noticed but not changed
<problems outside the task, or "Nothing.">
```

## When unsure

Stop and ask in the report instead of guessing. An unanswered question costs less than a wrong security decision.
