# Contributing

## Workflow

1. Each piece of work is a **chunk** from [docs/ROADMAP.md](docs/ROADMAP.md), with an ID like `KB-003`.
2. Claude writes the chunk spec and a prompt for the coding agent. Joey approves it.
3. The coding agent works on branch `<type>/kb-<nnn>-<short-name>` (see Branches and pull request titles below), commits locally and writes `.chunk-report.md` (format in [AGENTS.md](AGENTS.md)). It does not push yet.
4. Claude reviews the local branch on Joey's Mac (format in [CLAUDE.md](CLAUDE.md)). The coding agent fixes findings on the same branch until the review passes.
5. The coding agent pushes the branch and opens a pull request with `.chunk-report.md` as the description.
6. Joey merges. Nobody else merges to `main`.

## Branches and pull request titles

* Branches: `<type>/kb-<nnn>-<short-name>`, for example `fix/kb-014-migrate-env-duplicate-keys`.
* Pull request titles follow Conventional Commits, for example `fix(migrate-env): KB-014 skip keys defined twice`.
* Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, and `security` for any change to a file on the security-sensitive list in [AGENTS.md](AGENTS.md).

## Setup

Requires Go 1.24 or newer.

```bash
go test -race ./...
go build -trimpath -o keybroker ./cmd/keybroker
```

Try changes with a throwaway home directory so you never touch real keys:

```bash
export KEYBROKER_HOME=~/kb-test
./keybroker init
```

## CI checks

The CI workflow and the release workflow's `test` job both run
govulncheck (`go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...`). It
reports only Go standard library or module vulnerabilities whose affected
functions keybroker's code actually reaches, and exits non-zero on any
finding. A failure usually means a CVE in the Go standard library. CI builds
with the `toolchain` line in go.mod; when govulncheck reports a standard
library fix, raise that line to the fixed Go release
(`go mod edit -toolchain=go1.X.Y`). To update the pinned govulncheck
version, change `@v1.10.0` in the two workflow files; the Go checksum
database verifies the tool download, and nothing goes into go.mod or go.sum.

## Rules

* Read [AGENTS.md](AGENTS.md), [ANTI-SLOP.md](ANTI-SLOP.md) and [SECURITY.md](SECURITY.md) first.
* Standard library only, unless a dependency is approved in the chunk spec.
* Never put real keys, phantom tokens or passphrases in code, tests, commits or issues.
* Security vulnerabilities go through [SECURITY.md](SECURITY.md), not public issues.

## Commit messages

Imperative and specific: "Reject keys passed in --format before prompting". No "update files", no emoji.
