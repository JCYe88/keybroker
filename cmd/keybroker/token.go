package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"keybroker/internal/broker"
	"keybroker/internal/config"
)

// cmdToken dispatches the token subcommands: add and revoke. Both change
// only config.json; a running broker sees the change after a restart (D7).
func cmdToken(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: keybroker token add <service> --agent <name> [--cap N] | keybroker token revoke <service> --agent <name>")
	}
	switch args[0] {
	case "add":
		return cmdTokenAdd(args[1:])
	case "revoke":
		return cmdTokenRevoke(args[1:])
	default:
		return fmt.Errorf("unknown token command %q; usage: keybroker token add <service> --agent <name> [--cap N] | keybroker token revoke <service> --agent <name>", args[0])
	}
}

// cmdTokenAdd mints one named agent token for a service. The agent name
// and cap are checked, and the service and name checked against the
// config, BEFORE the vault passphrase is asked for, so a bad value fails
// without a prompt (D6). The minting itself runs after unlock through
// mintAgentToken, which tests call directly like storeService.
func cmdTokenAdd(args []string) error {
	fs := flag.NewFlagSet("token add", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error returned below already shows the usage line
	agent := fs.String("agent", "", "name for the new agent token")
	capN := fs.Int("cap", 0, "max requests per day for this agent (0 = no agent cap)")
	// Split on the service name so the flags after it parse (see
	// splitTokenArgs).
	positional, flagArgs, ok := splitTokenArgs(args)
	if !ok {
		return errors.New("usage: keybroker token add <service> --agent <name> [--cap N]; the service name comes first")
	}
	if err := fs.Parse(flagArgs); err != nil {
		return fmt.Errorf("%w; usage: keybroker token add <service> --agent <name> [--cap N]", err)
	}
	if len(positional) != 1 {
		if len(positional) > 1 {
			return fmt.Errorf("unexpected argument %q; usage: keybroker token add <service> --agent <name> [--cap N]", positional[1])
		}
		return errors.New("usage: keybroker token add <service> --agent <name> [--cap N]")
	}
	service := positional[0]
	if *agent == "" {
		return errors.New("usage: keybroker token add <service> --agent <name> [--cap N]; the agent name is required")
	}
	// Name and cap checks first: they need no config and no passphrase.
	if err := config.CheckAgentName(*agent); err != nil {
		return err
	}
	if *capN < 0 {
		return fmt.Errorf("--cap cannot be negative (0 means no agent cap); nothing was saved")
	}

	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, err := loadDecoyConfig(p)
	if err != nil {
		return err
	}
	svc, err := checkTokenTarget(cfg, service, *agent)
	if err != nil {
		return err
	}
	if *capN > 0 && svc.DailyRequestCap > 0 && *capN > svc.DailyRequestCap {
		fmt.Printf("Note: the service cap of %d/day is reached first.\n", svc.DailyRequestCap)
	}

	// token add asks for the vault passphrase (D6): it proves the person
	// running the command unlocked the vault, a speed bump against a
	// process acting as the user. The vault is opened and closed here even
	// though the token write only touches config.json, so the passphrase is
	// verified before anything is saved.
	_, v, err := loadAll(p)
	if err != nil {
		return err
	}
	defer v.Close()
	token, err := mintAgentToken(cfg, p.config, service, *agent, *capN, time.Now().UTC())
	if err != nil {
		return err
	}
	printAgentToken(os.Stdout, cfg, svc, *agent, token)
	fmt.Println(restartLine)
	return nil
}

// checkTokenTarget returns the service named by service, refusing unknown
// services and names the service already uses, revoked tokens included
// (a revoked name can never be reused, D5).
func checkTokenTarget(cfg *config.Config, service, agent string) (*config.Service, error) {
	svc, ok := cfg.Services[service]
	if !ok {
		return nil, fmt.Errorf("no service named %q; run: keybroker list", service)
	}
	for _, a := range svc.Agents {
		if a.Name == agent {
			if a.Revoked != "" {
				return nil, fmt.Errorf("agent %q of service %q was revoked on %s; a revoked name can never be reused, pick another name", agent, service, revokedDate(a.Revoked))
			}
			return nil, fmt.Errorf("service %q already has an agent token named %q (agent names must be unique within a service)", service, agent)
		}
	}
	return svc, nil
}

// splitTokenArgs separates the one positional service name from the flag
// arguments. The usage line is `token add <service> --agent <name>`: the
// service comes FIRST, then the flags. Go's flag package stops at the first
// positional argument, so the split happens on the first argument that is
// not a flag. Flags after the positional ("--cap 5") are flags again; "--"
// ends flag parsing and every argument after it is positional. A leading
// flag (other than "--") is refused: the caller put a flag where the
// service belongs, which Go's flag package would silently mis-parse.
// hasPositional reports false when the first argument is a flag.
func splitTokenArgs(args []string) (positional, flags []string, ok bool) {
	if len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "--" {
		return nil, nil, false
	}
	for i, a := range args {
		if a == "--" {
			return append(args[:i], args[i+1:]...), nil, true
		}
		if !strings.HasPrefix(a, "-") {
			return args[i : i+1], append(append([]string{}, args[:i]...), args[i+1:]...), true
		}
	}
	return nil, args, true
}

// mintAgentToken mints one agent token for a service: it generates a
// phantom token, records only its SHA-256 hash plus the name, cap and
// timestamps in the service's agent list, and saves the config. Nothing
// is saved on any error. A plain function so tests call it directly, like
// storeService.
func mintAgentToken(cfg *config.Config, configPath, service, agent string, capN int, now time.Time) (string, error) {
	if err := config.CheckAgentName(agent); err != nil {
		return "", err
	}
	if capN < 0 {
		return "", fmt.Errorf("--cap cannot be negative (0 means no agent cap); nothing was saved")
	}
	svc, ok := cfg.Services[service]
	if !ok {
		return "", fmt.Errorf("no service named %q; run: keybroker list", service)
	}
	for _, a := range svc.Agents {
		if a.Name == agent {
			return "", fmt.Errorf("service %q already has an agent token named %q (agent names must be unique within a service)", service, agent)
		}
	}
	token, hash, err := broker.NewPhantom()
	if err != nil {
		return "", err
	}
	svc.Agents = append(svc.Agents, config.AgentToken{
		Name:            agent,
		PhantomSHA256:   hash,
		DailyRequestCap: capN,
		Created:         now.Format(time.RFC3339),
	})
	if err := cfg.Save(configPath); err != nil {
		return "", err
	}
	return token, nil
}

// cmdTokenRevoke disables one token without asking for the vault
// passphrase (D6): it only reads and writes config.json, like the decoy
// commands. The entry stays with a revoked timestamp (D5); a revoked
// name can never be reused. --agent default revokes the service's
// original token.
func cmdTokenRevoke(args []string) error {
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error returned below already shows the usage line
	agent := fs.String("agent", "", "name of the agent token to revoke")
	// Split on the service name so the flags after it parse (see
	// splitTokenArgs).
	positional, flagArgs, ok := splitTokenArgs(args)
	if !ok {
		return errors.New("usage: keybroker token revoke <service> --agent <name>; the service name comes first")
	}
	if err := fs.Parse(flagArgs); err != nil {
		return fmt.Errorf("%w; usage: keybroker token revoke <service> --agent <name>", err)
	}
	if len(positional) != 1 {
		if len(positional) > 1 {
			return fmt.Errorf("unexpected argument %q; usage: keybroker token revoke <service> --agent <name>", positional[1])
		}
		return errors.New("usage: keybroker token revoke <service> --agent <name>")
	}
	service := positional[0]
	if *agent == "" {
		return errors.New("usage: keybroker token revoke <service> --agent <name>; the agent name is required")
	}
	// "default" names the service's original token and is the one name
	// revoke accepts that CheckAgentName would otherwise reserve.
	if *agent != config.AgentNameDefault {
		if err := config.CheckAgentName(*agent); err != nil {
			return err
		}
	}

	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, err := loadDecoyConfig(p)
	if err != nil {
		return err
	}
	svc, ok := cfg.Services[service]
	if !ok {
		return fmt.Errorf("no service named %q; run: keybroker list", service)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if *agent == config.AgentNameDefault {
		if svc.Revoked != "" {
			return fmt.Errorf("the default token of service %q was already revoked on %s", service, revokedDate(svc.Revoked))
		}
		svc.Revoked = now
		if err := cfg.Save(p.config); err != nil {
			return err
		}
		fmt.Printf("Revoked the default token of service %q.\n", service)
	} else {
		found := false
		for i := range svc.Agents {
			if svc.Agents[i].Name == *agent {
				if svc.Agents[i].Revoked != "" {
					return fmt.Errorf("agent %q of service %q was already revoked on %s", *agent, service, revokedDate(svc.Agents[i].Revoked))
				}
				svc.Agents[i].Revoked = now
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("service %q has no agent token named %q; run: keybroker list", service, *agent)
		}
		if err := cfg.Save(p.config); err != nil {
			return err
		}
		fmt.Printf("Revoked agent %q of service %q.\n", *agent, service)
	}
	fmt.Println(restartLine)
	fmt.Println("Remove the token from that agent's config; requests with it are now refused.")
	return nil
}

// revokedDate shortens an RFC 3339 revoked timestamp to its date part for
// user-facing messages. The config validation guarantees the shape, so a
// value that cannot parse prints as its raw text.
func revokedDate(stamp string) string {
	if t, err := time.Parse(time.RFC3339, stamp); err == nil {
		return t.Format("2006-01-02")
	}
	return stamp
}

// printAgentToken shows a new agent token once, with the service's env var
// name and base URL like printPhantom does for the original token. It
// writes to w so tests can capture the output without touching os.Stdout.
func printAgentToken(w io.Writer, cfg *config.Config, svc *config.Service, agent, token string) {
	fmt.Fprintf(w, "\nSaved agent %q for service %q. Your real key is still only in the encrypted vault.\n", agent, svc.Name)
	fmt.Fprintln(w, "Give this agent this phantom token instead (shown once, it only works through this broker):")
	envName := svc.EnvVar
	if envName == "" {
		envName = upperEnvName(svc.Name)
	}
	fmt.Fprintf(w, "\n  %s=%s\n", envName, token)
	if svc.BaseURLEnv != "" {
		fmt.Fprintf(w, "  %s=%s\n", svc.BaseURLEnv, cfg.BaseURL(svc))
	} else {
		fmt.Fprintf(w, "  # base URL for this service: %s\n", cfg.BaseURL(svc))
	}
	fmt.Fprintln(w, "\nThen start the broker with `keybroker run`. Restart it if it is already running.")
}

// upperEnvName derives the default env var name for a service: uppercase
// with dashes as underscores, suffixed _API_KEY. printPhantom and
// printAgentToken share it so a service without --env names its variable
// the same way in both outputs.
func upperEnvName(name string) string {
	return strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_API_KEY"
}
