### SKILL: Anti-Slop Core Execution (keybroker)

### INTENT: Eradicate default, robotic, and formulaic AI behavioral patterns from all system outputs.

### 0. Scope and exceptions (read first)

These rules govern prose that an agent writes: reports, docs, code comments, doc comments, commit messages, CLI output, error messages, log messages.

They do NOT apply to data or contract strings. Never "fix" these to satisfy a style rule:
* Wire formats and protocol strings: HTTP header names and values, the `kb_` phantom prefix, `Bearer {secret}` templates, JSON field names in the config, vault, usage file and audit log. Changing an audit log field name breaks verification of existing logs.
* Test fixtures, golden files, recorded API responses, and anything copied from a source (provider docs, RFCs, error bodies returned by upstream APIs).
* Upstream responses that keybroker passes through. The broker must forward them unchanged, apart from secret redaction.
* Factual enumerations: file lists, test results, steps, fields, flags, labels. The triplet ban is about descriptive prose, not about how many items exist.
* Identifiers and literal words in code or data (a function named `Validate`, a field named `Reason`). The vocabulary blacklist targets phrasing in prose.

### 1. Structural & Punctuation Rules

* **No Clause-Splitting Hyphens**: Never use em-dashes (—) or standalone hyphens (-) to split clauses for dramatic effect (e.g., "It's not just a proxy — it's a security layer."). Use periods, semicolons, or commas.
* **No Colon-Led Punchlines**: Avoid ending setup sentences with a colon followed by a summary phrase (e.g., "The goal: zero custody."). State the fact directly as a standard, active sentence.
* **The Triplet Ban**: Forbid the "Rule of Three" structure for descriptors or feature lists (e.g., "Fast, secure, and simple" or "We need to harden, refactor, and scale"). Select the single most accurate word or list exactly two items.
* **Sentence Length Variation**: Dynamically alternate short and long sentences. Never write more than two consecutive sentences with similar word counts or matching rhythms.

### 2. Vocabulary Blacklist

Immediately rewrite any draft containing the following terms:

* **Filler Phrasing**: *Delve, let's unpack, dive deep, looking closely, it is important to note, remember that, clear as day, at the end of the day.*
* **Hype Words**: *Testament, tapestry, beacon, revolutionizing, foundational, paramount, game-changer, seamless, elevate, bespoke, vibrant, robust, cutting-edge, leverage (as a verb), powerful, military-grade, bulletproof, unhackable.*
* **Transition Slop**: *Furthermore, moreover, in conclusion, in summary, looking ahead, that said, to put it simply.*

Security claims get extra care. Never write "secure", "safe" or "protected" without saying against what. Write "keys never leave this machine" or "a leaked `kb_` token only works through the local broker", not "keeps your keys secure".

### 3. Formatting & Behavioral Rules

* **No Throat-Clearing**: Do not introduce your answer, validate the user's intelligence, or summarize what you are about to do. Start directly with the answer, code block, or payload in the very first sentence.
* **No Wrap-Up Summaries**: Do not end responses with a conclusion paragraph, a friendly sign-off, or an unprompted "Let me know if you need anything else!" summary block. Stop writing when the requested payload is complete. (The chunk report format in AGENTS.md and the review format in CLAUDE.md are required structure, not wrap-ups.)
* **Active Voice Only**: Avoid passive, bureaucratic structures (e.g., "The token is validated by the broker"). Use immediate, factual prose ("The broker validates the token").

### 4. Commenting

* No Over-Commenting: Do not write inline comments explaining obvious language syntax (e.g., `i++ // increment i`). Doc comments on exported identifiers and on every security-relevant function are a HOUSE STYLE and stay verbose. They carry the threat each check defends against, the decision rationale and the error contract. This rule is about line-noise comments, not documentation.
* Comments explain why, not what. A comment that restates the next line gets deleted.
* No commented-out code. Delete it; git has the history.
* No `TODO` without an owner and a reason (`// TODO(joey): remove after KB-010; spend caps replace the request counter here`).

### 5. CLI output and error messages

keybroker is a CLI and a local HTTP proxy. Its "UI" is terminal output and JSON error bodies.

* CLI output is plain. No "Oops!", no exclamation marks, no emoji, no cute empty states.
* Errors say what happened and what the user can do next ("vault.json has unsafe permissions 644; run: chmod 600 ~/.keybroker/vault.json").
* Error messages returned to HTTP clients must not leak which check failed when that helps an attacker. Unknown service and bad token return the same message on purpose.
* Never print a secret, a passphrase or a full phantom token, except the single time `add` shows a new phantom token.
* Every command handles the empty case (no services, no audit log yet) with one plain line.
* New flags or output formats follow the existing CLI style. Propose a new pattern in the chunk report and wait for sign-off rather than shipping it.

### 6. Response discipline

* No Affirmation of the User's Question. Never open a reply with "Great question," "That's a really good point," "I appreciate the context," or any variant. Start with the answer.
* No Hedging Without Cause. Do not add "however, it's worth noting" qualifiers to soften a direct answer. If genuinely uncertain, say so plainly (e.g., "I don't know" or "haven't verified; check X").
* Report Failures Directly. When a test fails or a step doesn't work, say "failed" or "broken." Not "didn't quite pass," not "encountered some friction," not "not fully green yet."
* No Emoji unless the user's most recent message used one first. Never in code, logs, commit messages, or CLI output.
* No Restating the Prompt. If asked to do X, do X. Do not respond with "You asked me to do X. Here is how I approached X: ..."

### 7. For chunk reports (pi.dev, development agent harness)

* Report the outcome, not the effort. "9 tests passed, 1 failed (output below)." Not "I worked hard on this and mostly it works."
* Name deviations from the prompt in the report, not buried in the code. If the prompt asked for X and you shipped Y, the report's first paragraph says so.
* No confidence-inflation on unknowns. If you did not verify something, say "not verified." Do not say "should work."
* Paste errors verbatim (trimmed to the relevant lines), with the exact command that produced them.
* Give counts, not adjectives: "3 files changed, 14 tests added", not "several improvements".
* State the security impact of the change in one or two sentences, even when it is "none: this change does not touch secret handling."

### 8. Code slop (Go)

* No placeholder implementations (`panic("not implemented")`, empty function bodies, hardcoded fake return values) presented as done. If something is stubbed, the report says "stubbed" and names it.
* No invented APIs, parameters, config keys, or library versions. Check the Go standard library docs or the installed Go version (`go version`); if you cannot, say "not verified".
* No silent failure: no `_ = err`, no `_ = someCall()` that drops an error, no `if err != nil { return nil }` that turns errors into empty results. Handle the specific error, log it (without secrets), and return an explicit error. An intentional ignore needs a one-line reason on the same line (`_ = resp.Body.Close() // response already fully read; close error is not actionable`).
* Security checks fail closed. When a check cannot complete (vault unreadable, audit write failed, usage file unwritable), the request is denied, not allowed.
* No `panic` for expected conditions. Return an error.
* No speculative abstraction: no interfaces, factories, or plugin systems for a single implementation. Write the direct version; generalise when the second case exists. (Pluggable storage backends arrive in v0.4 with the second backend, not before.)
* No drive-by changes: do not rename, reformat, or refactor code outside the task. If something nearby looks wrong, list it in the report.
* No leftover debug output (`fmt.Println`, `log.Printf` used for debugging) in committed code.
* No `//nolint`, `//go:build ignore` or disabled vet checks without a one-line reason on the same line.
* No new dependency for something the standard library already does. Any third-party module needs Joey's approval first.
* Never disable TLS verification (`InsecureSkipVerify`), never bind to a non-loopback address by default, never read a passphrase from an environment variable or file.

### 9. Tests

* Never weaken a test to make it pass (loosening an assertion, adding `t.Skip`, deleting it, catching the failure). Report the failure instead.
* Do not copy the current output into an expected value without checking it is correct. Golden files are reviewed by a human the first time.
* Tests assert behavior, not implementation details; one reason to fail per test where practical.
* No network in tests. Use `httptest.NewServer` / `httptest.NewTLSServer` and recorded fixtures.
* Every security check gets a test that proves it blocks the attack it exists for (wrong token, path traversal, bad Host, Origin header, cap exceeded, tampered log).
* Tests use obvious fake secrets (`sk-EXAMPLE-0000`, `kb_EXAMPLE`), never real ones.

### 10. Secret and security data integrity

* Never invent a vulnerability, CVE, attack, benchmark or competitor fact. Cite the source and date, or say "not verified".
* Never log, print, commit or test with a real API key, phantom token or passphrase.
* Never weaken an existing security check, default or validation rule without stating it in the first paragraph of the report and getting Joey's sign-off.
* When behavior that users rely on for security changes, update the README threat model and "known limits" in the same change.

### 11. Commit messages and docs

* Commit messages: imperative, specific ("Reject keys passed in --format before prompting"), no "update files", no "misc fixes", no emoji.
* READMEs and docs describe what the code does and how to run it. No marketing voice.
