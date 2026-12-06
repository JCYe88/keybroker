package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"keybroker/internal/audit"
	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/control"
	"keybroker/internal/vault"
)

// controlHandler runs the three control-socket operations against a live
// broker: unlock (sealed to serving), reload (swap config and secrets) and
// status (a pure read). It implements control.Handler.
//
// The passphrase arrives as a string from the socket and is used to open
// the vault once, then dropped: nothing stores it, and no error built here
// ever quotes it.
type controlHandler struct {
	b      *broker.Broker
	p      paths
	stderr io.Writer
}

// Unlock opens the vault with the passphrase, runs every startup check
// cmdRun runs (services have keys, audit.Open, LoadUsage, NewLock), and
// only then swaps the broker from sealed to serving. Order matters: the
// sealed state stays until all checks pass, so any failure keeps the broker
// sealed and returns the error text (never the passphrase).
//
// The listen address cannot change here either: the HTTP listener and the
// Host allow list were built from the config read at sealed start, so a
// differing address is refused with instructions to restart, same as Reload.
//
// Threat: a process that can reach the socket must still not be able to
// serve a single request without the real passphrase; a half-validated
// config must never go into service.
func (h *controlHandler) Unlock(passphrase string) error {
	if !h.b.Sealed() {
		return errors.New("broker is not sealed")
	}
	cfg, err := config.Load(h.p.config)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if cfg.Listen != h.b.ListenAddr() {
		return errors.New("listen address changed; restart the broker")
	}
	v, err := vault.Unlock(h.p.vault, passphrase)
	if err != nil {
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return control.ErrWrongPassphrase
		}
		return err
	}
	defer v.Close()
	log, u, lk, err := startupChecks(h.p, cfg, v)
	if err != nil {
		return err
	}
	h.b.Unseal(cfg, v.Data.Secrets, log, u, lk)
	fmt.Fprintln(h.stderr, "keybroker: unsealed; requests are served")
	return nil
}

// Reload re-reads config.json and the vault with the passphrase, runs the
// same checks, and atomically replaces config and secrets for new requests.
// Usage counters, the audit log and the lock state carry over. A failed
// reload changes nothing: every failure returns before the swap, so the
// old config keeps serving.
//
// Two fields cannot change on reload: the listen address (the HTTP
// listener is already bound to the address from startup) and the timezone
// (the usage counters keep the zone they were loaded with, and caps reset
// in that zone). Both are refused with instructions to restart.
func (h *controlHandler) Reload(passphrase string) error {
	if h.b.Sealed() {
		return errors.New(broker.SealedMessage)
	}
	old := h.b.ConfigNow()
	newCfg, err := config.Load(h.p.config)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if newCfg.Listen != old.Listen {
		return errors.New("listen address changed; restart the broker")
	}
	if newCfg.Timezone != old.Timezone {
		return errors.New("timezone changed; restart the broker")
	}
	if len(newCfg.Services) == 0 {
		return errors.New("no services configured; add one with `keybroker add`")
	}
	v, err := vault.Unlock(h.p.vault, passphrase)
	if err != nil {
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return control.ErrWrongPassphrase
		}
		return err
	}
	defer v.Close()
	// Same key check as unseal: a config that names a service the vault has
	// no key for must not go into service (that service would 401 forever
	// and the user would not know why).
	for _, n := range newCfg.Names() {
		if v.Data.Secrets[n] == "" {
			return fmt.Errorf("service %q has no key in the vault; re-add it", n)
		}
	}
	// Carry the audit log, usage counters and lock over unchanged. The
	// vault's audit key is stable for a given vault file, so the running
	// chain continues on the same log object.
	h.b.ReloadRuntime(newCfg, v.Data.Secrets)
	fmt.Fprintln(h.stderr, "keybroker: reloaded config and vault")
	return nil
}

// Status answers the status op: no passphrase, one word, and nothing that
// reveals which check would fail.
func (h *controlHandler) Status() string {
	return h.b.Status(h.p.lock)
}

// startupChecks runs every check cmdRun runs at startup against a freshly
// unlocked vault: services exist and have keys, the audit log opens, the
// usage file loads, and the panic-button lock is built. Any failure
// returns an error and leaves the caller's state untouched.
func startupChecks(p paths, cfg *config.Config, v *vault.Vault) (*audit.Log, *broker.Usage, *broker.Lock, error) {
	if len(cfg.Services) == 0 {
		return nil, nil, nil, errors.New("no services configured; add one with `keybroker add`")
	}
	for _, n := range cfg.Names() {
		if v.Data.Secrets[n] == "" {
			return nil, nil, nil, fmt.Errorf("service %q has no key in the vault; re-add it", n)
		}
	}
	log, err := audit.Open(p.audit, v.Data.AuditKey)
	if err != nil {
		return nil, nil, nil, err
	}
	loc, err := cfg.Location()
	if err != nil {
		log.Close()
		return nil, nil, nil, err
	}
	u, err := broker.LoadUsage(p.usage, loc)
	if err != nil {
		log.Close()
		return nil, nil, nil, err
	}
	lk := broker.NewLock(p.lock, p.unlock, v.Data.AuditKey, os.Stderr)
	return log, u, lk, nil
}
