## Chunk
KB-<id>: <title>

## Deviations from the spec
None.

## What changed
<counts and facts>

## Acceptance criteria
- [ ] <criterion>

## Security impact
<checks touched and the threat each defends against, or "None: does not touch secret handling.">

## Verification
```
$ gofmt -l .
$ go vet ./...
$ go test -race ./...
```

## Not verified
Nothing.

## Noticed but not changed
Nothing.

## Checklist
- [ ] No real keys, phantom tokens or passphrases anywhere in this change
- [ ] No new dependencies (or approved in the chunk spec)
- [ ] Security checks fail closed; no defaults weakened
- [ ] Tests added for new behavior; attack tests for new security checks; no tests weakened
- [ ] README usage, threat model and known limits updated if behavior changed
- [ ] Follows ANTI-SLOP.md
