# keybroker

**Let AI agents use your API keys without ever seeing them.**

Your real keys go into an encrypted vault. Your agent gets *phantom tokens*
(`kb_...`) that only work through a broker on `127.0.0.1`. The broker checks
the token and the request against your rules, then adds the real key only on
the way to the one website that key belongs to.

```
 Agent / SDK  ──phantom token──▶  keybroker (127.0.0.1)  ──real key──▶  api.openai.com
 (Claude Code,                    • checks token                        (only this host)
  Codex, scripts)                 • checks method/path rules
                                  • daily cap
                                  • redacts the key from responses
                                  • writes a tamper-evident audit log
```

If a prompt injection makes your agent run `cat .env` or `printenv`, the
attacker gets a `kb_` token that is useless anywhere except your own machine,
and even there it can only do what your rules allow.

> **Status: prototype.** Tested, but not audited. Try it with test keys or keys
> that have low spend limits set at the provider, not your production keys.

---

## Quick start

### Install from a release

Every release page carries six archives (macOS and Linux and Windows, amd64
and arm64), each holding the `keybroker` binary (`keybroker.exe` on Windows),
`LICENSE` and `README.md`, plus a `SHA256SUMS` file. Download the archive for
your OS and `SHA256SUMS`, then check the download:

```bash
# Linux
sha256sum -c --ignore-missing SHA256SUMS

# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS
```

Both must print `OK` for your archive before you extract it.

To check that the archive was really built by this project's release
workflow (not just that it matches the release page), verify its attestation:

```bash
gh attestation verify keybroker_<tag>_$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/').tar.gz --repo JCYe88/keybroker
```

Then extract and install:

```bash
tar -xzf keybroker_<tag>_$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/').tar.gz
sudo mv keybroker /usr/local/bin/
keybroker version
```

On Windows, download `keybroker_<tag>_windows_amd64.zip` (or `_arm64.zip`)
and `SHA256SUMS`, then verify the checksum in PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 .\keybroker_<tag>_windows_amd64.zip
```

Compare the printed hash with the matching line in `SHA256SUMS`. Then check
the build attestation and extract:

```powershell
gh attestation verify .\keybroker_<tag>_windows_amd64.zip --repo JCYe88/keybroker
Expand-Archive .\keybroker_<tag>_windows_amd64.zip
.\keybroker.exe version
```

The Windows `.exe` is **not code-signed**: there is no Authenticode signature.
Windows SmartScreen may warn when you run it. The GitHub attestation (the
`gh attestation verify` command above) plus the SHA256 in `SHA256SUMS` are
how to check that the binary came from this project's release workflow. The
`windows/arm64` build is produced but **not tested**; no test runs on Windows
ARM.

### Homebrew

```bash
brew install JCYe88/keybroker/keybroker
```

Release archives carry GitHub build attestations that prove each one was
built by this repository's release workflow on GitHub's runners. Verify them
with the `gh attestation verify` command above: the checksums alone do not
prove that. The verify output shows the workflow ref (for example
`release.yml@refs/tags/v0.1.0`); check that it matches the version you
downloaded. Windows support is experimental and tested only in CI (see
[Windows](#windows-experimental)). The Linux build may work under WSL, but
this is untested.

### Build from source

Needs Go 1.24+. keybroker is standard-library code with one approved
golang.org/x dependency (`golang.org/x/sys`, used only for the Windows ACL and
console calls in KB-017), pinned to a released version and scanned by
govulncheck in CI.

```bash
go build -trimpath -o keybroker ./cmd/keybroker
go test -race ./...
```

### Your first two minutes

```bash
keybroker init        # create the encrypted vault; choose a passphrase (12+ chars)
keybroker add openai  # paste your real OpenAI key when asked (input hidden)
keybroker run         # start the broker (asks for the passphrase)
```

`add` checks the key with OpenAI, saves it to the vault and prints a phantom
token once:

```
OPENAI_API_KEY=kb_EXAMPLE
OPENAI_BASE_URL=http://127.0.0.1:8787/s/openai/v1
```

Point your agent at those two values: base URL
`http://127.0.0.1:8787/s/openai/v1`, API key the `kb_` token `add`
printed. Send it any request the rules allow (the preset allows
`GET /v1/models` and `POST /v1/chat/completions`), then watch the broker log
it:

```bash
keybroker verify-audit --show
```

The table shows the request with its decision. See
[Reading the audit log](#reading-the-audit-log) for what each column means.

### Move keys out of an existing .env

```bash
# dry run first
keybroker migrate-env path/to/.env
keybroker migrate-env path/to/.env --yes
```

After `migrate-env`, your `.env` looks like this:

```
OPENAI_API_KEY=kb_EXAMPLE_OPENAI
OPENAI_BASE_URL=http://127.0.0.1:8787/s/openai/v1
ANTHROPIC_API_KEY=kb_EXAMPLE_ANTHROPIC
ANTHROPIC_BASE_URL=http://127.0.0.1:8787/s/anthropic
```

The official OpenAI and Anthropic SDKs read `*_BASE_URL` and `*_API_KEY`, so
most code works unchanged. For other tools, set the tool's "base URL" or
"API endpoint" setting to the local URL shown by `keybroker list`; check that
tool's docs for the exact setting name.

If your `.env` sets `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` to a host other
than the provider's own (for example a LiteLLM server or a proxy),
`migrate-env` skips that key and leaves both lines unchanged, because the
key belongs to that other host, not to OpenAI or Anthropic. The skip message
shows the detected host and the `add --upstream` command to use, for example:

```bash
./keybroker add openai --upstream https://api.eigansys.com
```

If your `.env` defines the same key more than once (for example `OPENAI_API_KEY`
on two lines) and at least one definition holds a real value, `migrate-env`
skips that key and leaves every line unchanged. keybroker cannot know which
value your app reads, so moving the key would leave the real one readable in
the file. Delete the duplicates, keep one line, then run `migrate-env` again.

### Custom APIs

```bash
./keybroker add stripe-test \
  --upstream https://api.stripe.com \
  --header Authorization --format "Bearer {secret}" \
  --allow "GET:/v1/" --allow "POST:/v1/payment_intents" \
  --cap 200 --env STRIPE_API_KEY
```

Type `{secret}` literally in `--format`; never type the key itself. Shells save
every command line to a history file in plain text, so a key in `--format`
stays readable there after the command fails. `add` rejects a `--format` that
looks like it contains a key and asks you to rotate it.

Before saving a key, `add` sends it once to the service's verify endpoint on
the pinned upstream (for presets `GET /v1/models`, GitHub `GET /rate_limit`)
and saves the key only if the provider accepts it. Custom services must say
where to check:

```bash
./keybroker add stripe-test \
  --upstream https://api.stripe.com \
  --header Authorization --format "Bearer {secret}" \
  --verify-path /v1/balance \
  --allow "GET:/v1/" --cap 200 --env STRIPE_API_KEY
```

`--verify-path` overrides the preset's path. `--no-verify` skips the check
entirely and saves the key unchecked:

```bash
./keybroker add openai --no-verify
```

With `--no-verify` a wrong key stays in the vault and shows up as a 401 from
the provider on the first real request.

### Self-hosted OpenAI-compatible servers

The `openai-compatible` preset covers LiteLLM, vLLM and similar servers.
It allows exactly four calls: `GET /v1/models`, `POST /v1/chat/completions`,
`POST /v1/completions` and `POST /v1/embeddings`. Everything else (file
uploads, fine-tuning, batch, admin routes) is refused with 403 before the
real key is injected. The preset ships no upstream: your key belongs to
your server, not to a default host, so `add` requires `--upstream`.

```bash
./keybroker add litellm --preset openai-compatible --upstream https://llm.example.com
# or use the preset name as the service name:
./keybroker add openai-compatible --upstream https://llm.example.com
```

`--preset <name>` starts any service from a preset's rules while the service
keeps its own name. `--allow`, `--cap` and the other flags still override
the preset. The upstream must be `https://host` with no path prefix, like
every keybroker upstream.

### Use keybroker with a coding agent

The broker routes `/s/<service>/<path>` to that service's upstream: a request
to `http://127.0.0.1:8787/s/litellm/v1/chat/completions` goes to
`https://<your server>/v1/chat/completions` with the real key injected. So
any OpenAI-compatible client can point at keybroker: give it the base URL
`http://127.0.0.1:8787/s/<service>/v1` and use the `kb_` token that `add`
printed as its API key. The `/v1` matters: the broker forwards everything
after `/s/<service>` to your server unchanged, and the preset's rules cover
only `/v1/...` paths. `keybroker list` prints each service's local URL, and
for services from this preset it ends in `/v1` for exactly that reason;
`keybroker env` prints export lines for services that define a base-URL
variable.

OpenAI-SDK-style environment setup (the SDK appends `/chat/completions` to
the base URL it is given):

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/s/litellm/v1
export OPENAI_API_KEY=kb_EXAMPLE  # the token add printed
```

A coding agent's model config takes the same two values; the field names
vary by tool:

```json
{
  "base_url": "http://127.0.0.1:8787/s/litellm/v1",
  "api_key": "the kb_ token add printed",
  "model": "whatever your server serves"
}
```

If the agent leaks its configuration, what leaks is a localhost URL and a
`kb_` token that works nowhere except through your own broker, under the
rules and caps you set.

### Other commands

| Command | What it does |
|---|---|
| `keybroker list` | Services, rules and today's usage. Never shows secrets. |
| `keybroker env` | Prints `export *_BASE_URL=...` lines for your shell. |
| `keybroker remove <name>` | Deletes a service and its key. |
| `keybroker add <name> --replace` | Rotates a key and issues a new phantom token. |
| `keybroker decoy create --label <t>` | Plants a decoy token; prints it once, stores only its hash. |
| `keybroker decoy list` | Shows decoy labels and creation dates. |
| `keybroker decoy remove <label>` | Deletes a decoy. |
| `keybroker token add <service> --agent <name> [--cap N]` | Mints a per-agent token; prints it once, stores only its hash. |
| `keybroker token revoke <service> --agent <name>` | Disables one token without affecting the others. |
| `keybroker lock` | Panic button: every request gets 423 until `unlock`. Prints a report-and-revoke checklist. |
| `keybroker unlock` | Clears the lock; asks for the vault passphrase. Also unseals a broker started with `run --sealed`. |
| `keybroker reload` | Re-reads config.json and the vault in a running broker; asks for the passphrase. |
| `keybroker service install` | Writes the macOS LaunchAgents plist for start at login; prints the launchctl command. |
| `keybroker service uninstall` | Prints the launchctl bootout command and removes the plist. |
| `keybroker verify-audit` | Checks the audit log hasn't been edited. |
| `keybroker verify-audit --show` | Same check, then prints the verified entries as a table. See [Reading the audit log](#reading-the-audit-log). |
| `keybroker version` | Prints the version. Reads no config, vault or home directory. |

Files live in `~/.keybroker/` (override with `KEYBROKER_HOME`): `config.json`,
`vault.json`, `audit.log` and `usage.json`, all mode `0600` in a `0700` folder.
While the panic button is in use, `lock` and `unlock` marker files sit next
to them; see [Panic button](#panic-button-lock-and-unlock).

### Decoy tokens

A decoy is a `kb_` token that looks exactly like a real phantom token but
unlocks nothing. You plant it somewhere an attacker or a hijacked agent
would look: an old `.env` file, a forgotten notebook, a scratch script. The
broker stores only its SHA-256 hash and a label naming the planted place.

```bash
./keybroker decoy create --label old-env-file
```

This prints the token once. Paste it where you want the tripwire:

```
# /tmp/old-backup/.env  (nobody should be reading this anymore)
OPENAI_API_KEY=kb_EXAMPLE_DECOY
```

If any request reaching the broker carries that token, the broker denies it
with the same 401 a wrong token gets, writes a `decoy` audit entry, and
prints one loud line to the broker's stderr:

```
keybroker ALERT: decoy token "old-env-file" was used (GET service "openai"). Something read the place you planted it. Check what can read it, then run keybroker verify-audit --show.
```

The alert prints on every use, even while the audit log is broken. The
caller never learns it touched a decoy: the response is identical to any
wrong-token response, so an attacker gets no signal that the place was
detected.

`keybroker decoy list` shows the labels and creation dates (never hashes or
tokens), and `keybroker decoy remove <label>` deletes one. Neither command
asks for the vault passphrase, because both only read and write
`config.json`.

A running broker read the config at startup, so `create` and `remove` only
take effect after you restart `keybroker run`.

### Per-agent tokens

A service starts with one token (the one `add` printed, called agent
`default`). If several agents or scripts share a service, give each its own
token so you can tell them apart in the audit log and disable one without
breaking the rest:

```bash
./keybroker token add openai --agent pi --cap 2000
./keybroker token revoke openai --agent pi     # pi stops; everything else keeps working
```

`token add` asks for the vault passphrase and prints the new `kb_` token
once, with the service's env var and base URL. Only its SHA-256 hash is
stored in `config.json`. `token add` and `token revoke` take effect after
you restart `keybroker run`, like the decoy commands. A revoked token
answers exactly what a wrong token answers, so the holder learns nothing;
its name can never be reused.

Caps combine. A request needs a free slot under the service's
daily cap, which counts every token of the service, AND under its agent's
own cap (`--cap`, 0 = no agent cap; the `default` token has none). A
request refused by either cap moves neither counter.

```bash
$ ./keybroker list
openai
  upstream: https://api.openai.com (key pinned to this host)
  ...
  tokens:
    default 3 today, service cap only
    pi      14 today, 2000/day
    codex   3 today, service cap only
    old     1 today, service cap only, revoked 2026-01-03
```

### Spend caps

A spend cap limits how many dollars of API usage a service or one agent can
run in a local day. It is opt-in: a service without `daily_spend_cap_usd`
behaves exactly as before. Prices live in `config.json`, which you edit by
hand; keybroker ships no price table and never updates one, so a stale
price is never a keybroker bug. Money is decimal strings in the file and
exact integer micro-dollars (1 USD = 1,000,000) inside the broker.

```json
{
  "services": {
    "openai": {
      "cost_format": "openai",
      "daily_spend_cap_usd": "5.00",
      "prices": {
        "gpt-4o": { "input_per_mtok": "2.50", "output_per_mtok": "10.00" },
        "*": { "input_per_mtok": "0", "output_per_mtok": "0" }
      }
    }
  }
}
```

The example values are fake; use your provider's real prices. `cost_format`
is `"openai"` for OpenAI and OpenAI-compatible servers (set by the openai
preset) or `"anthropic"` for the Anthropic Messages API (set by the
anthropic preset). The `"*"` price applies to every model not listed, which
is how a local model priced at `"0"` works. A price key must match the
`"model"` field of the request body exactly. A request whose model has no
price is refused with 403 before it reaches the provider; so is any endpoint
keybroker cannot price (OpenAI: `POST /v1/chat/completions`,
`/v1/completions`, `/v1/embeddings`; Anthropic: `POST /v1/messages`). GET
requests like `/v1/models` are allowed and cost nothing. OpenAI streaming
requests must set `"stream_options": {"include_usage": true}` or they are
refused with 400: without it the response carries no token counts.

Agents can carry their own cap with `daily_spend_cap_usd` on their token
entry. A request needs room under the service cap AND its agent's cap.

`keybroker list` shows today's spend next to the caps:

```
openai
  upstream: https://api.openai.com (key pinned to this host)
  usage:    12 today, 1000/day
  spend:    spent $0.42 of $5.00 today
  ...
  tokens:
    pi      4 today, 200/day, spent $0.17 of $1.00 today
```

`verify-audit --show` prints a `COST` column with the price of each
spend-capped request. A response whose usage keybroker cannot read (an
oversized body, a stream cut off, a missing usage field) fails closed: the
service's spend counts as full until local midnight, every later request
gets 429, one stderr line names the service, and the audit entry says
`"reason": "cost unknown"`.

### Panic button (lock and unlock)

When something feels wrong, cut every request off in one command:

```bash
./keybroker lock      # no passphrase, works with or without a running broker
./keybroker unlock    # asks for the vault passphrase
```

`lock` writes a `lock` file in the keybroker home. A running broker sees it
on its next request and answers 423 (`keybroker is locked; the owner must
run keybroker unlock`) for every request until `unlock` runs, including
requests carrying valid phantom tokens. Each locked denial is audited
(`deny`, reason `broker locked`, status 423), and a decoy used while locked
still fires its alert.

The lock survives a broker restart: a broker started with the lock file
present starts locked. Deleting the lock file does not unlock a running
broker; the broker latches the lock in memory. Only `unlock` clears it, and
`unlock` proves it knows the vault passphrase. It removes the lock file
first, then writes an `unlock` proof whose MAC is keyed with the vault's
audit key, a value that exists only in the memory of a broker or CLI
process that just opened the vault. Removing the lock file first means a
request landing between the two writes can never make the broker re-latch
with no proof left to clear it. A running broker consumes the proof on its
next request; a broker started with no lock file simply starts unlocked and
removes a stale proof.

`lock` prints a report-and-revoke checklist: each service, its upstream
host, the provider's key-revocation page (the openai, anthropic and github
presets on their default upstreams) or a line pointing at the dashboard of
custom hosts, and the command to rotate the key
(`keybroker add <name> --replace`). Finish with `keybroker verify-audit
--show` to see what ran while the key was exposed, then `keybroker unlock`.
Nothing is sent to any provider automatically.

### Sealed start and reload

A broker started with `keybroker run --sealed` never asks for the
passphrase. It loads and validates config.json, opens the listener and a
private control socket, and refuses every proxy request with 423
(`broker sealed: run keybroker unlock`) until you unlock it. The refusal
writes no audit entry: the audit key lives inside the vault, which is not
open yet.

```bash
./keybroker run --sealed        # what the launchd job runs
./keybroker unlock              # asks for the passphrase, sends it over the socket
./keybroker reload              # re-reads config and vault without a restart
```

The two 423 bodies tell the states apart: `broker sealed: run keybroker
unlock` means the vault was never opened in this process; `keybroker is
locked; the owner must run keybroker unlock` is the KB-009 panic button.
`unlock` handles both: against a sealed broker it sends the passphrase over
the control socket; against a locked one it runs the proof flow. If a
broker is sealed and locked at the same time, one `unlock` run does both
with a single passphrase prompt.

`reload` applies added or removed services without a restart. It prompts
for the passphrase (the broker needs it to open the vault), re-reads
config.json, runs the same checks a startup runs, and swaps config and
secrets atomically: requests in flight finish on the old config, new
requests see the new one. A removed service's token stops working at once;
usage counters, the audit log and the lock state carry over. A failed
reload changes nothing. The listen address cannot change on reload: the
listener is already bound, so a differing address is refused with
`listen address changed; restart the broker`.

The control socket is `<home>/broker.sock`, mode `0600`, inside the `0700`
home directory. Startup refuses to start if the home directory is not
`0700` and owned by you, or if something that is not a socket sits at the
socket path (it is left untouched). One JSON request line in, one JSON
response line out; requests are capped at 4096 bytes with a 5 s deadline,
one connection at a time, and a wrong passphrase costs the sender a 1 s
delay. Nothing stores the passphrase. On linux the broker also checks the
peer's UID; on macOS the `0700` directory plus the `0600` socket are the
check, and on Windows the socket is an AF_UNIX socket protected by the home
directory's ACL with no peer check (see [Windows](#windows-experimental)
and the threat model).

### Start at login (macOS)

```bash
./keybroker service install     # writes ~/Library/LaunchAgents/dev.keybroker.broker.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.keybroker.broker.plist
```

`service install` writes the plist (mode `0644`) and prints the exact
`launchctl bootstrap` command; it does not run launchctl itself. The job
runs `<your keybroker> run --sealed` at login (`RunAtLoad` true,
`KeepAlive` false), so the broker starts sealed and every request is
refused until you run `keybroker unlock` with the passphrase. Its stderr
goes to `<home>/broker.log`. `KEYBROKER_HOME` is written into the plist
only if you have it set.

`keybroker service uninstall` prints the `launchctl bootout` command and
removes the plist. Both commands exit with `start at login is macOS only
for now` on other platforms.

### Reading the audit log

An allowed request writes **two entries**: an `"decision":"allow"` line with
no `status`, written before keybroker contacts the upstream, then an
`"decision":"upstream"` line with the upstream's HTTP status after the
response. An allow line with no matching upstream line means keybroker
stopped mid-request; a failed upstream call writes an upstream line with
502. Logs written before this change have a single `"allow"` line carrying
the status instead; both forms verify and print. Entries from concurrent
requests can interleave, so an allow line and its upstream line are not always
next to each other.

The `status` field means a different thing depending on the decision:

* **`"decision":"allow"`**: the request passed the rules and was logged before
  forwarding. New logs leave `status` empty here; old logs put the upstream's
  HTTP status in this line.
* **`"decision":"upstream"`**: the upstream answered. `status` is its HTTP
  code, passed through unchanged. A line like `"decision":"upstream",
  "status":401` means the provider rejected the request (often a wrong or
  revoked key). `"status":502` with `"reason": "upstream request failed"`
  means keybroker tried the call and got no answer back. `"reason": "response
  stream interrupted"` means the response body was cut off before it finished
  streaming.
* **`"decision":"deny"`**: `status` is the code keybroker returned itself and
  the upstream was never contacted.
* **`"decision":"decoy"`**: a request carried a planted decoy token. It is
  keybroker's own verdict, like a deny: `status` is the code returned to
  the caller (the same 401 a wrong token gets), the upstream was never
  contacted, and `reason` names the decoy label. In `verify-audit --show`
  the status prints under `BROKER` and `UPSTREAM` is `-`.

`verify-audit --show` prints the verified entries with `AGENT`, `BROKER`,
`UPSTREAM` and `COST` columns so the two kinds of status never sit in one
column. The `AGENT` column names the per-agent token a request used
(`default` for the original token); entries written before a token matched
(including a decoy sent on its own) and logs written before per-agent tokens
existed show `-`. A decoy sent together with a valid token names that
token's agent. Each audit entry also carries an `agent` field with the same
value. The `COST` column shows the price of spend-capped requests in dollars
with 6 decimals and `-` for everything else. Times print in your configured
`timezone` (or the computer's zone).

```
$ keybroker verify-audit --show
SEQ  TIME                     SERVICE  AGENT   METHOD  PATH                  DECISION  BROKER  UPSTREAM  REASON  COST
1    2026-01-02 09:14:03 PST  openai   default GET     /v1/models            allow     -       -         -       -
2    2026-01-02 09:14:03 PST  openai   default GET     /v1/models            upstream  -       200       -       -
3    2026-01-02 09:15:41 PST  openai   pi      POST    /v1/chat/completions  allow     -       -         -       -
4    2026-01-02 09:15:42 PST  openai   pi      POST    /v1/chat/completions  upstream  -       200       -       $0.002573
5    2026-01-02 09:16:02 PST  github   -       DELETE  /repos/acme/app       deny      403     -         blocked by policy: DELETE /repos/acme/app is not in this service's allow list  -
6    2026-01-02 09:17:30 PST  openai   -       GET     /v1/models            decoy     401     -         decoy token used (label "old-env-file"); unknown service or bad token  -
```

Rows 1–2 are one allowed request: logged, then answered by the provider with
401 (often a wrong or revoked key). Row 5 is keybroker's own 403. Row 6 is a
decoy hit: keybroker's own 401, with the planted place named in the reason. Paths longer
than 60 characters are cut with `…`. Fields that came from the agent's request
(path, reason) print with terminal control characters escaped and
backslashes doubled, so a crafted path cannot inject escape sequences into
your terminal.

**When the audit log can't be written** the broker refuses all requests with
503 (full disk, deleted or unrewritable file). That is deliberate: an unlogged
decision must never let a real key go upstream. You get one line on the
broker's stderr, and every request gets a 503 body saying the audit log is
unavailable, until you restart.

To recover, free disk space or fix the file's permissions, then run
`keybroker verify-audit`. If it passes, you can keep `audit.log` and just
restart the broker. Only when verification fails should you set the file aside
(for example `mv audit.log audit.log.old`) and restart, which starts a fresh
chain. keybroker never repairs a log on its own; `verify-audit` refuses a log
whose last line was cut off mid-write, so a power cut during a write leaves a
file you must set aside by hand.

### Daily cap reset time

Daily request caps reset at midnight in your time zone. By default that is the
computer's local zone. To pin a specific zone, add a top-level `timezone` field
to `~/.keybroker/config.json` with an IANA time zone name:

```json
{
  "version": 1,
  "listen": "127.0.0.1:8787",
  "timezone": "America/Los_Angeles",
  "services": { ... }
}
```

To find your IANA name on macOS or Linux, run `readlink /etc/localtime`; it ends
with the name, for example `.../zoneinfo/America/Los_Angeles`. Unknown names,
path-like values and `"Local"` fail validation and the broker refuses to start;
remove the field to use the computer's zone instead.

`keybroker list` prints when the caps reset, for example:

```
Daily caps reset at 00:00 America/Los_Angeles (in 6h 12m).
openai
  upstream: https://api.openai.com (key pinned to this host)
...
```

With `timezone` unset the first line reads
`Daily caps reset at 00:00 this computer's time (PST, in 6h 12m).` The line only
appears when at least one service has a daily cap.

---

## Windows (experimental)

Windows support is **experimental and tested only in CI**. Release pages
carry Windows archives (`keybroker_<tag>_windows_amd64.zip` and
`_arm64.zip`); see [Install from a release](#install-from-a-release) for
download, checksum and attestation steps. The `.exe` is not code-signed, so
SmartScreen may warn (the attestation plus SHA256SUMS are how to check it).
The `windows/arm64` archive is built but not tested; no test runs on Windows
ARM. The Linux build may work under WSL, but this is untested.

What works, and how:

- **Permissions are NTFS ACLs, not Unix mode bits.** keybroker creates its home
  folder, every secret file and the audit log with a private, protected DACL:
  the current user, SYSTEM and BUILTIN\Administrators only, no inherited
  entries. On startup it re-checks the ACL and refuses a home directory or file
  that is not private, or whose ACL cannot be read (it fails closed). It never
  rewrites the ACL of a path it did not create; it refuses instead.
- **The passphrase prompt hides input** by clearing the console's
  `ENABLE_ECHO_INPUT` flag and restoring the previous mode on every exit path.
  If the mode cannot be changed it prints `(warning: input may be visible)`.
- **The control socket is an AF_UNIX socket** protected by the home folder's
  ACL. There is **no peer-credential check** on Windows (linux checks the peer's
  UID; macOS and Windows rely on the directory ACL), so the home directory ACL
  is the whole check. See the threat model.
- **`keybroker service install|uninstall` is not supported on Windows yet.** It
  exits non-zero and points you at `keybroker run` in a terminal.

What CI cannot verify on Windows (it runs the test suite, but a runner is not a
real desktop):

- that the passphrase is really hidden in Windows Terminal, PowerShell or cmd;
- that a real second Windows user is blocked from the home directory;
- domain or Group Policy ACLs; Windows on ARM; older Windows versions;
- antivirus and SmartScreen behaviour;
- end-to-end use by a coding agent on Windows.

---

## Security design

Every item below is covered by a test (`go test ./...`) or was shown in the
end-to-end demo.

| Defense | What it stops |
|---|---|
| **Phantom tokens**, stored only as SHA-256 hashes and compared in constant time | A leaked `.env` or config file gives attackers nothing usable |
| **Key pinned to one HTTPS host**; upstream must be `https://host` with no path | Sending your OpenAI key anywhere other than OpenAI |
| **Real key can't be used as a token**; one service's token can't unlock another | Token confusion between services |
| **Default-deny method and path rules** (GitHub preset is read-only) | "Delete this repo"-style actions, even from a hijacked agent |
| **Path hardening**: rejects `..`, `.`, `//` and encoded slashes | Escaping an allowed prefix (`/v1/../admin`) |
| **Daily request caps**, persisted so a restart doesn't reset them | Runaway loops and drained budgets |
| **Loopback-only listener**; refuses to start on `0.0.0.0` | Exposing your keys to your network |
| **Exact `Host` header check** | DNS-rebinding attacks from malicious web pages |
| **Rejects requests carrying `Origin` / `Sec-Fetch-Site`** | Web pages in your browser calling the broker |
| **Strips `Authorization`, `X-Api-Key` and `Cookie` before forwarding; drops `Set-Cookie` coming back** | Phantom tokens or cookies leaking upstream |
| **Response redaction**, including keys split across stream chunks | An upstream echoing the key back into the agent's context |
| **Ignores `HTTPS_PROXY`** for upstream calls; TLS 1.2+ | A tampered environment rerouting secret-bearing traffic |
| **Vault**: AES-256-GCM, PBKDF2-SHA256 at 600k iterations, header bound as AAD, weak settings refused | Offline reading of keys; downgrading the KDF |
| **No passphrase from env vars or files** | Agents reading the passphrase the same way they'd read `.env` |
| **HMAC-chained audit log** (key held in the vault); broker refuses to start if the log was edited | Attackers quietly deleting or rewriting history |
| **Panic button**: `lock` file checked per request, latched in memory; `unlock` proof MAC keyed with the vault's audit key | Stopping every request instantly when something looks wrong, without the attacker being able to undo it from files |
| **Refuses files other users can read or write** (Unix mode bits; NTFS ACLs on Windows: owner, protected DACL, only you / SYSTEM / Administrators) | Other users on the machine reading your vault or config |
| **Atomic writes** | Crashes corrupting the vault or config |

### Why not the OS keychain?

We checked. On macOS and Linux, keychain entries created through the
`security` / `secret-tool` command-line tools can usually be read back by
**any process running as you**, including an AI agent running shell
commands. A passphrase the agent never sees is stronger against that threat.
The right long-term answer is hardware-backed storage with a user-presence
check (Touch ID or Secure Enclave via a signed native helper), or running the
broker as a separate OS user. Both are on the roadmap.

## Threat model and known limits (read this)

**Designed to protect against**
- Prompt injection that tries to read keys from files, env vars or logs
- Agents or scripts sending keys to the wrong host
- Agents doing more than they should with a key (writes, deletes, runaway loops)
- A runaway or hijacked agent burning money: a spend cap limits the dollars
  one service or agent can spend in a day. It is not a billing record, and
  requests already in flight can overshoot it (see known limits)
- Leaked `.env` and config files, and edited audit logs
- **A hijacked agent that must be stopped now: `keybroker lock` refuses every request with 423 until the passphrase holder runs `keybroker unlock`. An agent that deletes the lock file cannot unlock a running broker (the lock is latched in memory) and still needs the passphrase to start the broker
- A broker started at login (`run --sealed`) serves nothing until the passphrase arrives over the control socket. The socket lives in the `0700` home directory and is `0600`; startup refuses a home directory that is not `0700` and owned by you, and refuses any non-socket file at the socket path. On linux the broker also reads the peer's UID and refuses a mismatch; on macOS it cannot (the standard library offers no peer-credential call there), and on Windows the socket is an AF_UNIX socket with **no peer check**, so on both of those the directory ACL (and the socket's own permissions on macOS) are the whole check. A wrong passphrase is answered after a 1 s delay, one connection is handled at a time, and nothing stores the passphrase

**Not protected yet**
- **Audit entries are not fsynced**, so a power cut can lose the last
  entries even though the surviving chain verifies. See [When the audit log
  can't be written](#when-the-audit-log-cant-be-written) for what happens
  when a write actually fails.
- **An attacker with full control of your user account.** They could keylog
  your passphrase, attach a debugger to the broker (`ptrace` is limited by
  default on many Linux distros, and macOS restricts it, but don't rely on
  that), or kill it. Planned: separate OS user mode and hardware-backed keys.
- **Weak passphrases.** The vault file can be brute-forced offline. Use a long
  passphrase.
- **Anything the rules allow.** If your rules allow `POST /v1/`, a hijacked
  agent can make those calls, up to the cap. Keep rules tight.
- **Caps count requests, not dollars or tokens.** Also set spend limits at the
  provider. See [Spend caps](#spend-caps) for the dollar caps and their limits.
- **With `timezone` empty, the broker uses the computer's zone, which the `TZ`
  environment variable can change.** A process started with a different `TZ`
  resets caps at a different midnight. Set `timezone` in config.json to pin the
  reset time.
- **On upgrade day, or right after editing `timezone`, today's counts can reset
  once, early.** The usage file records only a day key; when the key changes for
  any reason other than midnight, counts restart from zero that day. After that,
  resets happen at local midnight as expected.
- **`add` sends the key once to the service's own upstream** (the pinned host)
  to check it, unless `--no-verify` is set. A passing check only proves the
  verify endpoint accepted the key, not that the key is scoped or limited the
  way you want. `--no-verify` saves unchecked keys: a wrong key sits in the
  vault until the first real request fails with a 401.
- **Redaction only catches the exact key string**, not encoded versions such
  as base64. In streams it holds back a few bytes until the next chunk.
- **Windows support is experimental and tested only in CI.** Release pages
carry Windows archives, but the `.exe` is not code-signed and SmartScreen
behavior is unverified. The control socket has no peer-credential check
there, so the home directory ACL is the whole check. The `windows/arm64`
archive is built but untested. CI cannot confirm the passphrase is really
hidden in a given terminal, that a second Windows user is blocked, domain or
Group Policy ACLs, older Windows, antivirus or SmartScreen, or end-to-end
agent use. See [Windows (experimental)](#windows-experimental).
- **Decoy detection only works when the decoy is sent to this broker.** A
  decoy used directly against the provider (bypassing the local broker)
  fails there and raises no alert here. The alert proves something read the
  planted place, not what it did with the token.
- **An older keybroker binary refuses a config that has decoys.** The `decoys`
  field is new; update before planting one, or an old `run` will not start.
- **An older keybroker binary refuses a config that has per-agent tokens.**
  The `agents` and `revoked` fields are new; update before minting one, or
  an old `run` will not start.
- **A revoked token keeps working until the broker restarts.** A running
  broker read the config at startup, so `token revoke` only takes effect
  after `keybroker run` restarts. Restart promptly after revoking a token
  you believe leaked.
- **The passphrase on `token add` is a speed bump, not a wall.** A process
  running as you can edit `config.json` directly and add a token hash of
  its choosing; that token works at the next `run`, like any config change.
  The passphrase only proves that whoever ran the command knew it.
- **New services take effect after `keybroker reload` (or a restart).** A
  running broker serves the config it loaded. `reload` applies added or
  removed services without a restart, but a revoked token still needs the
  reload to take effect. A lost phantom token means `add --replace`.
- **`migrate-env` reads only the `.env` file you point it at.** Keys sitting
  in your shell environment or in other config files are not detected or
  moved.
- **An agent can run `keybroker lock`.** That is denial of service only: it
  stops requests but exposes nothing, and only the passphrase holder can
  run `unlock`. Still, a hijacked agent can keep your agents idle until you
  notice.
- **No leaked-key reporting in the `lock` checklist yet.** It links the
  revocation pages of the openai, anthropic and github presets on their
  default upstreams and points custom hosts at their dashboard. Nothing is
  reported or sent to any provider automatically.
- **A corrupted or world-readable lock file keeps the broker locked until
  you restart it.** The broker latches it with no id, so no proof can
  match; delete the file and run `keybroker run` again.
- **`lock` and `unlock` only affect this broker.** Providers keep serving
  keys used directly against them, bypassing keybroker.
- **A spend cap is a damage limiter, not a billing record.** Every request
  already in flight when the cap is reached can finish and push spend past
  the cap, and it is not only one: concurrent requests each overshoot, so a
  burst of N requests can overshoot by up to N requests' cost. Cost is only
  known after the response, so the check cannot see it.
- **Spend-cap prices are whatever you typed.** keybroker ships no prices and
  never updates them; a wrong or stale price in `config.json` charges wrong.
  Check your provider's pricing page when models or prices change.
- **Cached-token discounts are not applied.** Anthropic cache reads and
  writes count as full-price input tokens, so spend can read high against
  your provider bill.
- **Only the listed endpoints can be priced.** OpenAI: `POST
  /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`. Anthropic:
  `POST /v1/messages`. On a spend-capped service any other POST is refused
  with 403; GET requests are allowed and cost nothing, so a service can
  still be queried for free.
- **OpenAI streaming needs `include_usage`.** A spend-capped OpenAI service
  refuses streams that do not set `"stream_options": {"include_usage":
  true}`, with 400.
- **An older keybroker binary refuses a config with spend caps.** The
  `cost_format`, `prices` and `daily_spend_cap_usd` fields are new; update
  before setting one, or an old `run` will not start.
- **Upstreams must be `https://host` with no path prefix.** keybroker
  refuses http upstreams and upstreams carrying a path, so a local server
  that only listens on plain http (a common LiteLLM or vLLM setup) needs
  TLS in front of it, for example a reverse proxy on the same host. The
  `openai-compatible` preset inherits this rule: its `--upstream` must be
  https and host-only.
- **Not independently audited.**

## Roadmap (from the product plan)

1. **Phase 1 (this prototype):** vault, phantom tokens, policies, caps, audit.
   Next steps: dollar/token spend caps for AI APIs, `keybroker exec -- claude`
   wrapper, Touch ID / Secure Enclave helper on macOS, separate-user mode.
2. **Phase 2:** MCP gateway, per-session short-lived tokens, phone approval
   for risky actions, prompt-injection check on tool results (optionally with
   a local model).
3. **Phase 3:** server/homelab mode (Docker, KMS/TPM), multi-user OAuth.
4. **Phase 4:** cloud control plane that holds **no keys**; signed policies only.
5. **Phase 5:** public threat model, fuzzing, signed reproducible releases,
   third-party audit, bug bounty.

## Layout

```
cmd/keybroker/        CLI
internal/broker/      proxy, phantom tokens, caps, redaction (+ tests)
internal/vault/       encrypted vault (+ tests)
internal/audit/       HMAC-chained audit log (+ tests)
internal/config/      services, presets, validation (+ tests)
internal/control/     private Unix socket: unlock, reload, status (+ tests)
internal/service/     macOS LaunchAgents plist for start at login (+ tests)
internal/envfile/     .env rewriting (+ tests)
internal/prompt/      hidden terminal input (stty on macOS/Linux, console API on Windows)
internal/fsutil/      atomic writes, permission checks (Unix mode bits; NTFS ACLs on Windows)
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
