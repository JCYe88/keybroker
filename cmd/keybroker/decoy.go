package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"keybroker/internal/broker"
	"keybroker/internal/config"
)

// restartLine is printed by decoy create and decoy remove: a running broker
// read the config once at startup, so it only sees decoy changes after a
// restart (KB-007 decision D7).
const restartLine = "Restart keybroker run to apply this."

// cmdDecoy dispatches the decoy subcommands: create, list and remove.
func cmdDecoy(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: keybroker decoy create --label <text> | decoy list | decoy remove <label>")
	}
	switch args[0] {
	case "create":
		return cmdDecoyCreate(args[1:])
	case "list":
		return cmdDecoyList(args[1:])
	case "remove":
		return cmdDecoyRemove(args[1:])
	default:
		return fmt.Errorf("unknown decoy command %q; usage: keybroker decoy create --label <text> | decoy list | decoy remove <label>", args[0])
	}
}

// loadDecoyConfig reads config.json without asking for the vault passphrase:
// decoy commands only read and write config.json, never the vault (KB-007
// decision D6), so they work even where the vault is locked away.
func loadDecoyConfig(p paths) (*config.Config, error) {
	cfg, err := config.Load(p.config)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("not initialised yet: run `keybroker init` first")
		}
		return nil, err
	}
	return cfg, nil
}

// cmdDecoyCreate validates the label, makes a phantom token whose hash is
// stored in config.json, and prints the token once. The token itself is
// never written anywhere: config.json holds only the label, the SHA-256
// hash and the creation time. On any failure nothing is saved.
func cmdDecoyCreate(args []string) error {
	fs := flag.NewFlagSet("decoy create", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error returned below already shows the usage line
	label := fs.String("label", "", "where the decoy is planted, e.g. \"old-env-file\"")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w; usage: keybroker decoy create --label <text>", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; usage: keybroker decoy create --label <text>", fs.Arg(0))
	}
	if *label == "" {
		return errors.New("usage: keybroker decoy create --label <text>; the label names where you plant the decoy")
	}
	if err := config.CheckDecoyLabel(*label); err != nil {
		return err
	}

	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, err := loadDecoyConfig(p)
	if err != nil {
		return err
	}
	for _, d := range cfg.Decoys {
		if d.Label == *label {
			return fmt.Errorf("a decoy named %q already exists (labels must be unique; remove it first or pick another name)", *label)
		}
	}

	token, hash, err := broker.NewPhantom()
	if err != nil {
		return err
	}
	cfg.Decoys = append(cfg.Decoys, config.Decoy{
		Label:         *label,
		PhantomSHA256: hash,
		Created:       time.Now().UTC().Format(time.RFC3339),
	})
	if err := cfg.Save(p.config); err != nil {
		return err
	}

	fmt.Println("Decoy created. Plant this token where an attacker or a hijacked agent would look,")
	fmt.Println("for example an old .env file nobody reads anymore:")
	fmt.Println()
	fmt.Printf("  %s\n", token)
	fmt.Println()
	fmt.Println("It unlocks nothing. If any request ever carries it, the broker denies it,")
	fmt.Println("writes a decoy audit entry and prints an alert naming the label.")
	fmt.Println("The token is shown once and only its hash is stored; if you lose it, plant a new decoy.")
	fmt.Println(restartLine)
	return nil
}

// cmdDecoyList prints one line per decoy: the label and the creation date.
// It never prints a hash or a token; hashes exist only to compare, and
// printing them would widen where token-derived data leaks.
func cmdDecoyList(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q; usage: keybroker decoy list", args[0])
	}
	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, err := loadDecoyConfig(p)
	if err != nil {
		return err
	}
	if len(cfg.Decoys) == 0 {
		fmt.Println("No decoys yet. Create one with keybroker decoy create --label <where you plant it>.")
		return nil
	}
	for _, d := range cfg.Decoys {
		fmt.Printf("%s\tcreated %s\n", d.Label, d.Created)
	}
	return nil
}

// cmdDecoyRemove deletes the decoy with the exact label given. An unknown
// label is an error that suggests `keybroker decoy list`; nothing is saved
// when the label does not match.
func cmdDecoyRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: keybroker decoy remove <label>")
	}
	label := args[0]
	p, err := getPaths()
	if err != nil {
		return err
	}
	cfg, err := loadDecoyConfig(p)
	if err != nil {
		return err
	}
	idx := -1
	for i, d := range cfg.Decoys {
		if d.Label == label {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("no decoy named %q; run: keybroker decoy list", label)
	}
	cfg.Decoys = append(cfg.Decoys[:idx], cfg.Decoys[idx+1:]...)
	if err := cfg.Save(p.config); err != nil {
		return err
	}
	fmt.Printf("Removed decoy %q. The token it held unlocks nothing and can stay where you planted it.\n", label)
	fmt.Println(restartLine)
	return nil
}
