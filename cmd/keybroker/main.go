// Command keybroker lets AI agents use your API keys without ever seeing them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/control"
	"keybroker/internal/envfile"
	"keybroker/internal/fsutil"
	"keybroker/internal/prompt"
	"keybroker/internal/service"
	"keybroker/internal/vault"

	// Embeds the IANA time zone database so config.Load validates timezone
	// the same way on every OS, even where the system database is missing.
	_ "time/tzdata"
)

// version is the keybroker build version. A plain build says "dev"; the
// release workflow injects the git tag at build time with
// -ldflags "-X main.version=<tag>" (KB-013).
var version = "dev"

const usage = `keybroker: let AI agents use your API keys without ever seeing them.

Usage:
  keybroker init                      Create the encrypted vault (asks for a passphrase)
  keybroker add <preset|name> [flags] Store a key; prints the phantom token to use instead
  keybroker migrate-env <file> [--yes] Move known keys out of a .env file into the vault
  keybroker list                      Show services, rules and today's usage (never secrets)
  keybroker env                       Print base-URL exports for your shell
  keybroker remove <name>             Delete a service and its key
  keybroker decoy create --label <t>  Plant a decoy token; prints it once, stores only its hash
  keybroker decoy list                Show decoy labels and creation dates
  keybroker decoy remove <label>      Delete a decoy
  keybroker token add <service>       Mint a named per-agent token; --agent <name> [--cap N]
  keybroker token revoke <service>    Disable one token; --agent <name> (default = original token)
  keybroker run [--sealed]           Start the broker; --sealed waits for keybroker unlock
  keybroker lock                      Panic button: deny every request (423) until unlock
  keybroker unlock                    Clear the lock, or unseal a sealed broker
  keybroker reload                    Re-read config and vault without restarting
  keybroker service install|uninstall Start at login on macOS (writes a launchd plist)
  keybroker verify-audit [--show]     Check the audit log; --show prints the entries as a table
  keybroker version                   Print the keybroker version (reads no config or vault)

Presets: openai, anthropic, github (read-only by default), openai-compatible (self-hosted; needs --upstream)
Custom:  keybroker add myapi --upstream https://api.example.com --header Authorization \
           --format "Bearer {secret}" --verify-path /v1/models --allow "GET,POST:/v1/" --cap 500 --env MYAPI_KEY
Self-hosted OpenAI-compatible server (LiteLLM, vLLM and similar):
         keybroker add litellm --preset openai-compatible --upstream https://llm.example.com

add checks the pasted key against the service's verify endpoint before saving
it. Custom services must pass --verify-path (for example "/v1/models") or
--no-verify to skip the check.

Files live in ~/.keybroker (override with KEYBROKER_HOME).
The passphrase is never read from an environment variable: an agent could read that.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		err = dispatch(os.Args[1], os.Args[2:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// commands maps each subcommand name to its handler. dispatch runs one;
// the table exists so tests can prove every command the lock checklist
// prints actually has a handler here.
var commands = map[string]func([]string) error{
	"init":         func([]string) error { return cmdInit() },
	"add":          cmdAdd,
	"migrate-env":  cmdMigrateEnv,
	"list":         func([]string) error { return cmdList() },
	"env":          func([]string) error { return cmdEnv() },
	"remove":       cmdRemove,
	"decoy":        cmdDecoy,
	"token":        cmdToken,
	"lock":         func([]string) error { return cmdLock() },
	"unlock":       func([]string) error { return cmdUnlock() },
	"run":          func(args []string) error { return run(args) },
	"reload":       func([]string) error { return cmdReload() },
	"service":      cmdService,
	"verify-audit": cmdVerifyAudit,
	"version":      cmdVersion,
}

// dispatch runs one subcommand with its arguments.
func dispatch(name string, args []string) error {
	if h, ok := commands[name]; ok {
		return h(args)
	}
	return fmt.Errorf("unknown command %q (try: keybroker help)", name)
}

type paths struct{ dir, config, vault, audit, usage, lock, unlock, sock string }

func getPaths() (paths, error) {
	dir := os.Getenv("KEYBROKER_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return paths{}, err
		}
		dir = filepath.Join(home, ".keybroker")
	}
	return paths{
		dir:    dir,
		config: filepath.Join(dir, "config.json"),
		vault:  filepath.Join(dir, "vault.json"),
		audit:  filepath.Join(dir, "audit.log"),
		usage:  filepath.Join(dir, "usage.json"),
		lock:   filepath.Join(dir, "lock"),
		unlock: filepath.Join(dir, "unlock"),
		sock:   filepath.Join(dir, "broker.sock"),
	}, nil
}

func loadAll(p paths) (*config.Config, *vault.Vault, error) {
	if err := fsutil.CheckPrivate(p.dir); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(p.config)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, errors.New("not initialised yet: run `keybroker init` first")
		}
		return nil, nil, err
	}
	pass, err := prompt.Hidden("Vault passphrase: ")
	if err != nil {
		return nil, nil, err
	}
	v, err := vault.Unlock(p.vault, pass)
	if err != nil {
		return nil, nil, err
	}
	return cfg, v, nil
}

func cmdInit() error {
	p, err := getPaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.config); err == nil {
		return fmt.Errorf("already initialised at %s", p.dir)
	}
	// Create the home private: 0700 on Unix, and on Windows a private, protected
	// DACL when the directory is newly created (decision D3). An existing home is
	// left as it is; the vault file keybroker writes into it is private regardless.
	if err := fsutil.EnsurePrivateDir(p.dir); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Choose a vault passphrase (at least %d characters).\n", vault.MinPassphraseLen)
	fmt.Fprintln(os.Stderr, "Don't reuse one an AI agent could find in a file, a script or your shell history.")
	pass, err := prompt.Hidden("New passphrase: ")
	if err != nil {
		return err
	}
	again, err := prompt.Hidden("Repeat passphrase: ")
	if err != nil {
		return err
	}
	if pass != again {
		return errors.New("passphrases do not match")
	}
	v, err := vault.Create(p.vault, pass, vault.DefaultIterations)
	if err != nil {
		return err
	}
	defer v.Close()
	if err := config.New().Save(p.config); err != nil {
		return err
	}
	fmt.Printf("Initialised keybroker in %s\n", p.dir)
	fmt.Println("Next: `keybroker add openai` (or anthropic / github), or `keybroker migrate-env .env`.")
	return nil
}

type allowFlags []config.Rule

func (a *allowFlags) String() string { return "" }
func (a *allowFlags) Set(s string) error {
	m, prefix, ok := strings.Cut(s, ":")
	if !ok {
		return errors.New(`use the form "GET,POST:/v1/"`)
	}
	var ms []string
	for _, x := range strings.Split(m, ",") {
		ms = append(ms, strings.ToUpper(strings.TrimSpace(x)))
	}
	*a = append(*a, config.Rule{Methods: ms, PathPrefix: prefix})
	return nil
}

func cmdAdd(args []string) error {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: keybroker add <preset|name> [flags]")
	}
	name := args[0]
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	preset := fs.String("preset", "", "start from this preset's rules while the service keeps its own name")
	upstream := fs.String("upstream", "", "https://host of the real API")
	header := fs.String("header", "", "header that carries the key")
	format := fs.String("format", "", `header value template, e.g. "Bearer {secret}"`)
	verifyPath := fs.String("verify-path", "", "path the key is checked against, e.g. /v1/models (overrides the preset's path)")
	noVerify := fs.Bool("no-verify", false, "skip checking the key with the provider; a wrong key is saved unchecked")
	capN := fs.Int("cap", -1, "max requests per day (0 = unlimited)")
	envVar := fs.String("env", "", "env var name that should hold the phantom token")
	replace := fs.Bool("replace", false, "replace an existing service with the same name")
	var allow allowFlags
	fs.Var(&allow, "allow", `allowed "METHODS:/path/prefix" (repeatable)`)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	// Check the template before touching the vault or prompting: a real key
	// typed into --format is already in shell history, so refuse early and
	// tell the user to rotate it (see config.CheckAuthFormat).
	if *format != "" {
		if err := config.CheckAuthFormat(*format); err != nil {
			return err
		}
	}
	// Check the verify path before touching the vault or prompting, so a bad
	// value fails without writing anything under KEYBROKER_HOME.
	if *verifyPath != "" {
		if err := config.CheckVerifyPath(*verifyPath); err != nil {
			return err
		}
	}
	// Resolve which preset (if any) this service starts from. Every check
	// below runs before getPaths, loadAll or any prompt, so a bad preset or a
	// missing --upstream writes nothing under KEYBROKER_HOME.
	presetName := ""
	if *preset != "" {
		if _, ok := config.Presets()[*preset]; !ok {
			return fmt.Errorf("unknown preset %q; presets are: %s. Nothing was saved.", *preset, strings.Join(config.PresetNames(), ", "))
		}
		if _, isPreset := config.Presets()[name]; isPreset && name != *preset {
			return fmt.Errorf("service name %q is the %q preset and cannot take --preset %s; presets are: %s. Name the service after your own server instead (for example \"litellm\"). Nothing was saved.", name, name, *preset, strings.Join(config.PresetNames(), ", "))
		}
		presetName = *preset
	} else if _, ok := config.Presets()[name]; ok {
		presetName = name
	}

	svc := config.Service{Name: name}
	if presetName != "" {
		svc = config.Presets()[presetName]
		svc.Name = name
	}
	if *upstream != "" {
		svc.Upstream = *upstream
	}
	if *header != "" {
		svc.AuthHeader = *header
	}
	if *format != "" {
		svc.AuthFormat = *format
	}
	if len(allow) > 0 {
		svc.Allow = allow
	}
	if *capN >= 0 {
		svc.DailyRequestCap = *capN
	}
	if *envVar != "" {
		svc.EnvVar = *envVar
	}
	if svc.AuthFormat == "" {
		svc.AuthFormat = "Bearer {secret}"
	}
	if svc.AuthHeader == "" {
		svc.AuthHeader = "Authorization"
	}
	if *verifyPath != "" {
		svc.VerifyPath = *verifyPath
	}
	if presetName == "" && *verifyPath == "" && !*noVerify {
		return errors.New("custom services need a way to check the key: pass --verify-path (for example \"/v1/models\") or --no-verify to save it unchecked. Nothing was saved.")
	}
	if presetName != "" && svc.Upstream == "" {
		return fmt.Errorf("the %q preset has no upstream of its own: your key belongs to your server, not to a default host. Pass --upstream https://<your server> (https, host only, no path). Nothing was saved.", presetName)
	}

	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, v, err := loadAll(p)
	if err != nil {
		return err
	}
	defer v.Close()
	if _, exists := cfg.Services[name]; exists && !*replace {
		return fmt.Errorf("service %q already exists (use --replace to rotate it)", name)
	}
	secret, err := prompt.Hidden(fmt.Sprintf("Paste the real key for %s (input hidden): ", name))
	if err != nil {
		return err
	}
	if *noVerify {
		fmt.Fprintln(os.Stderr, "Skipping the key check. A wrong key will show up as a 401 from the provider on the first real request.")
	}
	token, err := storeService(cfg, v, svc, secret, p, broker.DefaultTransport(), !*noVerify)
	if err != nil {
		return err
	}
	printPhantom(cfg, cfg.Services[name], token)
	return nil
}

// storeService validates, optionally checks the key against the provider's
// verify endpoint, then saves the secret to the vault and the config. When
// verify is true nothing is written unless the provider accepts the key; the
// request goes through rt, and nothing before the vault write may send the
// key. migrate-env calls it with verify false so it keeps its current
// behavior and sends no verify request.
func storeService(cfg *config.Config, v *vault.Vault, svc config.Service, secret string, p paths, rt http.RoundTripper, verify bool) (string, error) {
	secret = strings.TrimSpace(secret)
	if len(secret) < 8 {
		return "", errors.New("that key looks too short; nothing was saved")
	}
	if broker.IsPhantom(secret) {
		return "", errors.New("that is a phantom token, not a real key; nothing was saved")
	}
	token, hash, err := broker.NewPhantom()
	if err != nil {
		return "", err
	}
	svc.PhantomSHA256 = hash
	if err := svc.Validate(); err != nil {
		return "", err
	}
	if verify {
		upstream, uerr := url.Parse(svc.Upstream)
		if uerr != nil || upstream == nil || upstream.Host == "" {
			return "", fmt.Errorf("cannot check the key: invalid upstream %q. Nothing was saved.", svc.Upstream)
		}
		fmt.Fprintf(os.Stderr, "Checking the key: GET https://%s%s\n", upstream.Host, svc.VerifyPath)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := broker.VerifyKey(ctx, rt, &svc, secret); err != nil {
			return "", err
		}
	}
	v.Data.Secrets[svc.Name] = secret
	if err := v.Save(); err != nil {
		return "", err
	}
	s := svc
	cfg.Services[svc.Name] = &s
	if err := cfg.Save(p.config); err != nil {
		return "", err
	}
	return token, nil
}

func printPhantom(cfg *config.Config, s *config.Service, token string) {
	fmt.Printf("\nSaved %q. Your real key is now only in the encrypted vault.\n", s.Name)
	fmt.Println("Give your agent this phantom token instead (shown once, it only works through this broker):")
	envName := s.EnvVar
	if envName == "" {
		envName = upperEnvName(s.Name)
	}
	fmt.Printf("\n  %s=%s\n", envName, token)
	if s.BaseURLEnv != "" {
		fmt.Printf("  %s=%s\n", s.BaseURLEnv, cfg.BaseURL(s))
	} else {
		fmt.Printf("  # base URL for this service: %s\n", cfg.BaseURL(s))
	}
	fmt.Println("\nThen start the broker with `keybroker run`. Restart it if it is already running.")
}

func cmdMigrateEnv(args []string) error {
	fs := flag.NewFlagSet("migrate-env", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "actually rewrite the file")
	if len(args) < 1 {
		return errors.New("usage: keybroker migrate-env <path/to/.env> [--yes]")
	}
	file := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	lines := envfile.Parse(string(raw))
	plan := planMigrate(file, lines)
	if len(plan.Moves) == 0 && len(plan.Skips) == 0 {
		fmt.Println("No known keys found (looked for OPENAI_API_KEY, ANTHROPIC_API_KEY, GITHUB_TOKEN). Nothing changed.")
		return nil
	}
	fmt.Println("Keys that will move into the vault:")
	if len(plan.Moves) == 0 {
		fmt.Println("  none")
	}
	for _, m := range plan.Moves {
		fmt.Printf("  %s -> service %q\n", m.Key, m.Preset)
		if m.RewritesBaseURL {
			fmt.Printf("    %s -> rewritten to the broker URL\n", config.Presets()[m.Preset].BaseURLEnv)
		}
	}
	if len(plan.Skips) > 0 {
		fmt.Println("Keys that will be skipped:")
		for _, s := range plan.Skips {
			fmt.Printf("  skipped %s: %s\n", s.Key, s.Reason)
		}
	}
	if !*yes {
		fmt.Println("\nDry run only. Re-run with --yes to rewrite the file.")
		return nil
	}
	if len(plan.Moves) == 0 {
		fmt.Println("Nothing moved. The file is unchanged.")
		return nil
	}
	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, v, err := loadAll(p)
	if err != nil {
		return err
	}
	defer v.Close()
	tokens := map[string]string{}
	brokerURLs := map[string]string{}
	for _, m := range plan.Moves {
		if _, exists := cfg.Services[m.Preset]; exists {
			fmt.Printf("  skipped %s: service %q already exists (remove it first to replace)\n", m.Key, m.Preset)
			continue
		}
		svc := config.Presets()[m.Preset]
		svc.Name = m.Preset
		token, err := storeService(cfg, v, svc, m.Value, p, nil, false)
		if err != nil {
			return fmt.Errorf("%s: %w", m.Key, err)
		}
		tokens[m.Preset] = token
		s := cfg.Services[m.Preset]
		if s.BaseURLEnv != "" {
			brokerURLs[m.Preset] = cfg.BaseURL(s)
		}
		fmt.Printf("  moved %s\n", m.Key)
	}
	if len(tokens) == 0 {
		fmt.Println("Nothing moved. The file is unchanged.")
		return nil
	}
	lines = applyMigratePlan(lines, plan.Moves, tokens, brokerURLs)
	if err := fsutil.WriteFileAtomic(file, []byte(envfile.Render(lines))); err != nil {
		return err
	}
	fmt.Printf("\nRewrote %s with phantom tokens. Start the broker with `keybroker run`.\n", file)
	fmt.Println("Tip: the old keys may still be in git history or backups. Rotating them at the provider is the safe move.")
	return nil
}

func cmdList() error {
	p, err := getPaths()
	if err != nil {
		return err
	}
	return listServices(os.Stdout, p)
}

// listServices prints the service table to w. It is a plain function over
// its paths and writer so tests can pin KEYBROKER_HOME and capture output.
func listServices(w io.Writer, p paths) error {
	cfg, err := config.Load(p.config)
	if err != nil {
		return err
	}
	loc, err := cfg.Location()
	if err != nil {
		return err
	}
	now := time.Now()
	u, err := broker.LoadUsage(p.usage, loc)
	if err != nil {
		return err
	}
	if line := capsResetLine(cfg, now, u.ResetsAt(now)); line != "" {
		fmt.Fprintln(w, line)
	}
	if len(cfg.Services) == 0 {
		fmt.Fprintln(w, "No services yet. Try `keybroker add openai`.")
		return nil
	}
	for _, n := range cfg.Names() {
		s := cfg.Services[n]
		capS := "no cap"
		if s.DailyRequestCap > 0 {
			capS = strconv.Itoa(s.DailyRequestCap) + "/day"
		}
		fmt.Fprintf(w, "%s\n  upstream: %s (key pinned to this host)\n  local:    %s\n  usage:    %d today, %s\n",
			n, s.Upstream, cfg.BaseURL(s), u.Today(n, now), capS)
		if line := spendLine(s.DailySpendCapUSD, u.SpendToday(n, now)); line != "" {
			fmt.Fprintf(w, "  spend:    %s\n", line)
		}
		fmt.Fprintf(w, "  allow:\n")
		for _, r := range s.Allow {
			fmt.Fprintf(w, "    %s %s*\n", strings.Join(r.Methods, ","), r.PathPrefix)
		}
		if len(s.Agents) > 0 {
			fmt.Fprint(w, "  tokens:\n")
			// The default token always prints first. It carries the service
			// cap, never an agent cap of its own.
			defaultLine := fmt.Sprintf("    default\t%d today, service cap only", u.Today(n, now))
			if s.Revoked != "" {
				defaultLine += ", revoked " + revokedDate(s.Revoked)
			}
			fmt.Fprintln(w, defaultLine)
			for _, a := range s.Agents {
				fmt.Fprint(w, agentTokenLine(n, a, u, now))
			}
		}
	}
	return nil
}

// spendLine renders the "spent $X.XX of $Y.YY today" line for a service or
// agent with a daily spend cap (KB-010). It returns "" when the cap is
// empty, so configurations without spend caps print no spend line. The cap
// comes from the config as a decimal string and is shown as typed; the
// spent amount is today's micro-dollar total in dollars with 2 decimals.
func spendLine(capUSD string, spentMicro int64) string {
	if capUSD == "" {
		return ""
	}
	return fmt.Sprintf("spent $%.2f of $%s today", float64(spentMicro)/1e6, capUSD)
}

// agentTokenLine renders one per-token line for `list`: the agent name,
// today's count, the cap that governs it, and the revoked date when the
// token is disabled. A revoked token's count still prints: the running
// broker may have charged it before the restart that applies the revoke.
// An agent with a spend cap gets its spend appended on the same line.
func agentTokenLine(service string, a config.AgentToken, u *broker.Usage, now time.Time) string {
	line := fmt.Sprintf("    %s\t%d today, ", a.Name, u.TodayAgent(service, a.Name, now))
	if a.DailyRequestCap > 0 {
		line += strconv.Itoa(a.DailyRequestCap) + "/day"
	} else {
		line += "service cap only"
	}
	if spend := spendLine(a.DailySpendCapUSD, u.SpendToday(service+"/"+a.Name, now)); spend != "" {
		line += ", " + spend
	}
	if a.Revoked != "" {
		line += ", revoked " + revokedDate(a.Revoked)
	}
	return line + "\n"
}

// capsResetLine is the `list` header line telling the user when daily caps
// reset and the countdown from now to the reset. It returns "" when no
// service has a daily cap, so nothing prints for configurations that have no
// caps to reset. Pure function of its arguments so tests can pin the clock.
func capsResetLine(cfg *config.Config, now, resetAt time.Time) string {
	hasCap := false
	for _, s := range cfg.Services {
		if s.DailyRequestCap > 0 {
			hasCap = true
			break
		}
	}
	if !hasCap {
		return ""
	}
	d := resetAt.Sub(now)
	hours := int(d.Hours())
	minutes := int(d.Minutes()) - hours*60
	if cfg.Timezone == "" {
		return fmt.Sprintf("Daily caps reset at 00:00 this computer's time (%s, in %dh %dm).", resetAt.Format("MST"), hours, minutes)
	}
	return fmt.Sprintf("Daily caps reset at 00:00 %s (in %dh %dm).", cfg.Timezone, hours, minutes)
}

func cmdEnv() error {
	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, err := config.Load(p.config)
	if err != nil {
		return err
	}
	fmt.Println("# Base URLs (phantom tokens were shown once when you added each key)")
	for _, n := range cfg.Names() {
		s := cfg.Services[n]
		if s.BaseURLEnv != "" {
			fmt.Printf("export %s=%s\n", s.BaseURLEnv, cfg.BaseURL(s))
		} else {
			fmt.Printf("# %s: %s\n", n, cfg.BaseURL(s))
		}
	}
	return nil
}

func cmdRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: keybroker remove <name>")
	}
	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, v, err := loadAll(p)
	if err != nil {
		return err
	}
	defer v.Close()
	if _, ok := cfg.Services[args[0]]; !ok {
		return fmt.Errorf("no service named %q", args[0])
	}
	delete(v.Data.Secrets, args[0])
	if err := v.Save(); err != nil {
		return err
	}
	delete(cfg.Services, args[0])
	if err := cfg.Save(p.config); err != nil {
		return err
	}
	fmt.Printf("Removed %q. Also revoke the key at the provider if you no longer need it.\n", args[0])
	return nil
}

// run starts the broker. Plain `keybroker run` keeps its terminal
// behavior: prompt for the passphrase, run the startup checks, serve.
// `keybroker run --sealed` (what the launchd job runs) skips the prompt:
// it loads and validates config.json, opens the HTTP listener and the
// control socket, and denies every request with 423 until `keybroker
// unlock` sends the passphrase over the socket. Threat: a broker started
// at login has no terminal; it must never forward a request before the
// owner proves they know the passphrase.
func run(args []string) error {
	sealed := false
	for _, a := range args {
		if a != "--sealed" {
			return fmt.Errorf("unknown flag %q for run; usage: keybroker run [--sealed]", a)
		}
		sealed = true
	}
	p, err := getPaths()
	if err != nil {
		return err
	}
	if sealed {
		return runSealed(p)
	}
	cfg, v, err := loadAll(p)
	if err != nil {
		return err
	}
	defer v.Close()
	if len(cfg.Services) == 0 {
		return errors.New("no services configured; add one with `keybroker add`")
	}
	for _, n := range cfg.Names() {
		if v.Data.Secrets[n] == "" {
			return fmt.Errorf("service %q has no key in the vault; re-add it", n)
		}
	}
	log, err := audit.Open(p.audit, v.Data.AuditKey)
	if err != nil {
		return err
	}
	defer log.Close()
	loc, err := cfg.Location()
	if err != nil {
		return err
	}
	u, err := broker.LoadUsage(p.usage, loc)
	if err != nil {
		return err
	}
	b := broker.New(cfg, v.Data.Secrets, log, u, nil)
	// Panic button (KB-009): the broker checks <home>/lock on every request.
	// Building the lock and calling Locked() here also removes a stale
	// unlock file at startup when no lock exists (decision D8), and prints
	// the locked line up front when the broker starts already locked.
	lk := broker.NewLock(p.lock, p.unlock, v.Data.AuditKey, os.Stderr)
	b.SetLock(lk)
	if lk.Locked() {
		fmt.Println("keybroker is LOCKED; run keybroker unlock")
	}
	// The control socket opens on a plain run too (KB-012) so `keybroker
	// reload` works without a restart. Unlock refuses on an unsealed
	// broker; status answers the CLI's sealed check.
	cs, err := control.Listen(p.sock, &controlHandler{b: b, p: p, stderr: os.Stderr})
	if err != nil {
		return err
	}
	defer cs.Close()
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           b,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shut); err != nil {
			fmt.Fprintln(os.Stderr, "error: graceful shutdown failed:", err)
		}
	}()
	go cs.Serve() // exits when Close runs at shutdown
	fmt.Printf("keybroker listening on http://%s (loopback only). Ctrl+C to stop.\n", cfg.Listen)
	for _, n := range cfg.Names() {
		fmt.Printf("  %-12s -> %s\n", n, cfg.Services[n].Upstream)
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// runSealed starts the broker without reading the passphrase (KB-012).
// It loads and validates config.json (a broken config must fail startup,
// not surface later as a mystery 423), opens the control socket, opens the
// HTTP listener, and prints one stderr line. Every proxy request gets 423
// with no audit entry until `keybroker unlock` completes.
func runSealed(p paths) error {
	cfg, err := config.Load(p.config)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("not initialised yet: run `keybroker init` first")
		}
		return err
	}
	b := broker.NewSealed(cfg, nil)
	cs, err := control.Listen(p.sock, &controlHandler{b: b, p: p, stderr: os.Stderr})
	if err != nil {
		return err
	}
	defer cs.Close()
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           b,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shut); err != nil {
			fmt.Fprintln(os.Stderr, "error: graceful shutdown failed:", err)
		}
	}()
	go cs.Serve()
	fmt.Fprintln(os.Stderr, "keybroker: started sealed; run keybroker unlock")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// cmdReload asks a running broker to re-read config.json and the vault
// (KB-012). It prompts for the passphrase because the broker needs it to
// open the vault; nothing is stored. A sealed broker answers with the
// sealed message and the command exits with that error.
func cmdReload() error {
	p, err := getPaths()
	if err != nil {
		return err
	}
	// Probe the status first so a missing broker fails with a clear message
	// instead of a wasted passphrase prompt.
	if state, err := socketState(p.sock); err != nil {
		return fmt.Errorf("cannot reach the broker (%w); start it with `keybroker run` first", err)
	} else if state == "sealed" {
		return errors.New(broker.SealedMessage)
	}
	fmt.Fprint(os.Stderr, "Vault passphrase: ")
	pass, err := prompt.Hidden("")
	if err != nil {
		return err
	}
	resp, err := control.Send(p.sock, control.Request{Op: control.OpReload, Passphrase: pass})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	fmt.Println("Reloaded. New services work immediately; removed services stop working.")
	return nil
}

// cmdService dispatches `keybroker service install|uninstall` (KB-012).
func cmdService(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: keybroker service install|uninstall")
	}
	switch args[0] {
	case "install":
		return service.Install()
	case "uninstall":
		return service.Uninstall()
	default:
		return fmt.Errorf("unknown service command %q; use: keybroker service install|uninstall", args[0])
	}
}

// cmdVersion prints the build version and exits. It reads no config, vault
// or home directory and needs no passphrase, so it works on a machine where
// keybroker was never initialised and never creates anything.
func cmdVersion(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("version takes no arguments; usage: keybroker version")
	}
	fmt.Printf("keybroker %s\n", version)
	return nil
}

func cmdVerifyAudit(args []string) error {
	show, err := parseVerifyAuditFlags(args)
	if err != nil {
		return err
	}
	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, v, err := loadAll(p)
	if err != nil {
		return err
	}
	defer v.Close()
	if show {
		loc, err := cfg.Location()
		if err != nil {
			return err
		}
		return showAuditLog(os.Stdout, p.audit, v.Data.AuditKey, loc)
	}
	n, err := audit.Verify(p.audit, v.Data.AuditKey)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("No audit log yet.")
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit log FAILED after %d good entries: %w", n, err)
	}
	fmt.Printf("Audit log OK: %d entries, chain intact.\n", n)
	return nil
}

// parseVerifyAuditFlags parses verify-audit arguments. verify-audit takes
// no positional arguments and one flag; anything else is an error that
// names the problem and shows the usage line.
func parseVerifyAuditFlags(args []string) (bool, error) {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error returned below already shows the usage line
	show := fs.Bool("show", false, "print the verified audit entries as a table")
	if err := fs.Parse(args); err != nil {
		return false, fmt.Errorf("%w; usage: keybroker verify-audit [--show]", err)
	}
	if fs.NArg() > 0 {
		return false, fmt.Errorf("unexpected argument %q; usage: keybroker verify-audit [--show]", fs.Arg(0))
	}
	return *show, nil
}
